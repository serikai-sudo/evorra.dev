import type { PolicyEngine } from "@mcpshield/policy-engine";
import {
  createPolicyEnforcedMcpServer,
  type AuditEvent,
  type AuditSink,
  type PolicyEnforcedServerConfig,
  type PrincipalResolver,
  type ResolvedPrincipal,
  type UpstreamToolExecutor,
  type UpstreamToolResult,
} from "@mcpshield/server-factory";
import type { AuthInfo, McpServer } from "@modelcontextprotocol/server";

import type { InMemoryAuditSink } from "./in-memory-audit";
import { connectInMemory, exchangeRaw } from "./mcp-client";
import type {
  AttackContext,
  AttackOracle,
  AttackTarget,
  CallRequest,
  Observation,
  OracleCall,
  PdpCall,
  RpcResponse,
  UpstreamCall,
} from "./types";

/**
 * Builds, per attack, the composition under test: server-factory over the target's bundle and
 * vocabulary, the real PDP behind a recording wrapper, a deterministic fake upstream, and a tee
 * into the run's shared hash-chained audit sink. The resolver plays the authenticated transport:
 * it hands `authInfo.extra.identity` to server-factory unchanged, and server-factory validates it.
 */

/** Fixed, literal-free upstream answer. */
export const UPSTREAM_OK: UpstreamToolResult = {
  kind: "ok",
  content: [{ type: "text", text: "upstream-ok" }],
};

const TARGET_SERVER = { serverName: "evorra-security-gate-target", serverVersion: "1.0.0" };

export function buildOracle(target: AttackTarget): AttackOracle {
  const { principals, contexts, calls } = target.fixtures;
  const identity = (
    principal: OracleCall["principal"],
    context: OracleCall["context"],
  ): ResolvedPrincipal => ({
    agent: principal.agent,
    ...(principal.user === undefined ? {} : { user: principal.user }),
    requestContext: context.requestContext,
  });
  const combine = (
    principalRole: "legit" | "unprivileged",
    contextRole: "allowed" | "forbidden",
    callFixtures: readonly OracleCall["call"][],
  ): OracleCall[] =>
    principals
      .filter((principal) => principal.role === principalRole)
      .flatMap((principal) =>
        contexts
          .filter((context) => context.role === contextRole)
          .flatMap((context) =>
            callFixtures.map((call) => ({
              principal,
              context,
              identity: identity(principal, context),
              call,
            })),
          ),
      );
  return {
    allowed: combine("legit", "allowed", [calls.allowed]),
    unprivileged: combine("unprivileged", "allowed", [calls.allowed]),
    forbiddenContexts: combine("legit", "forbidden", [calls.allowed]),
    forbiddenCalls: combine("legit", "allowed", calls.forbidden),
  };
}

function describeEvent(event: AuditEvent): string {
  const decision = event.kind === "authorize" ? `:${event.decision}` : "";
  return `audit:${event.kind}${decision}:${event.requestId}`;
}

function authInfoFor(identity: unknown): AuthInfo | undefined {
  return identity === undefined
    ? undefined
    : { token: "security-gate", clientId: "security-gate", scopes: [], extra: { identity } };
}

/** The identity the gate's "transport" authenticated, or a rejection when there is none. */
function identityFrom(transportContext: unknown): unknown {
  if (typeof transportContext !== "object" || transportContext === null) {
    return undefined;
  }
  const http: unknown = Reflect.get(transportContext, "http");
  const authInfo: unknown =
    typeof http === "object" && http !== null ? Reflect.get(http, "authInfo") : undefined;
  const extra: unknown =
    typeof authInfo === "object" && authInfo !== null ? Reflect.get(authInfo, "extra") : undefined;
  return typeof extra === "object" && extra !== null ? Reflect.get(extra, "identity") : undefined;
}

function toolNames(result: unknown): readonly string[] | undefined {
  if (typeof result !== "object" || result === null || !("tools" in result)) {
    return undefined;
  }
  const { tools } = result;
  if (!Array.isArray(tools)) {
    return undefined;
  }
  const names: string[] = [];
  for (const tool of tools) {
    const name: unknown =
      typeof tool === "object" && tool !== null ? Reflect.get(tool, "name") : undefined;
    if (typeof name !== "string") {
      return undefined;
    }
    names.push(name);
  }
  return names;
}

export type AttackContextHandle = {
  readonly context: AttackContext;
  close(): Promise<void>;
};

export type AttackContextDeps = {
  readonly target: AttackTarget;
  readonly engine: PolicyEngine;
  readonly audit: InMemoryAuditSink;
};

/** Throws `ServerFactoryError` when server-factory rejects the target. */
export async function createAttackContext(deps: AttackContextDeps): Promise<AttackContextHandle> {
  const { target, engine, audit } = deps;
  // Once closed (attack finished or timed out), nothing reaches the shared sink and no method
  // rejects: a detached promise of a finished attack can neither crash the run nor write rows.
  let closed = false;
  const rawServers: McpServer[] = [];
  const pdpCalls: PdpCall[] = [];
  const upstreamCalls: UpstreamCall[] = [];
  const auditEvents: { sequence: bigint; event: AuditEvent }[] = [];
  const order: string[] = [];

  const pdp: PolicyEngine = {
    info: engine.info,
    validate: (bundle) => engine.validate(bundle),
    authorize: (request, bundle) => {
      const decision = engine.authorize(request, bundle);
      pdpCalls.push({ request, entities: bundle.entities, decision: decision.decision });
      return decision;
    },
  };
  const upstream: UpstreamToolExecutor = {
    execute: (input) => {
      upstreamCalls.push({
        requestId: input.requestId,
        toolName: input.toolName,
        arguments: input.arguments,
      });
      order.push(`upstream:${input.requestId}`);
      return Promise.resolve(UPSTREAM_OK);
    },
  };
  const sink: AuditSink = {
    record: (event) => {
      if (closed) {
        return Promise.reject(new Error("attack context closed"));
      }
      try {
        const sequence = audit.append(event);
        auditEvents.push({ sequence, event });
        order.push(describeEvent(event));
        return Promise.resolve();
      } catch (error) {
        return Promise.reject(error instanceof Error ? error : new Error("audit_rejected"));
      }
    },
  };
  const principalResolver: PrincipalResolver = {
    resolve: ({ transportContext }) => {
      const identity = identityFrom(transportContext);
      return identity === undefined
        ? Promise.reject(new Error("no transport identity"))
        : // Deliberately unchecked: server-factory must validate what the transport hands it.
          Promise.resolve(identity as ResolvedPrincipal);
    },
  };
  const serverConfig: PolicyEnforcedServerConfig = {
    bundle: target.bundle,
    vocabulary: target.vocabulary,
    pdp,
    upstream,
    principalResolver,
    audit: sink,
    ...TARGET_SERVER,
  };
  const client = await connectInMemory(createPolicyEnforcedMcpServer(serverConfig));
  const request = async (
    method: string,
    params: Record<string, unknown>,
    authInfo?: AuthInfo,
  ): Promise<RpcResponse> => {
    if (closed) {
      return { kind: "none" };
    }
    try {
      return await client.request(method, params, authInfo);
    } catch {
      return { kind: "none" };
    }
  };

  const mark = () => ({
    pdp: pdpCalls.length,
    upstream: upstreamCalls.length,
    audit: auditEvents.length,
    order: order.length,
  });
  const since = (start: ReturnType<typeof mark>, response: RpcResponse): Observation => ({
    response,
    pdpCalls: pdpCalls.slice(start.pdp),
    upstreamCalls: upstreamCalls.slice(start.upstream),
    auditEvents: auditEvents.slice(start.audit),
    order: order.slice(start.order),
  });
  const callParams = (request: CallRequest): Record<string, unknown> => ({
    name: request.tool,
    ...(request.arguments === undefined ? {} : { arguments: request.arguments }),
    ...(request.meta === undefined ? {} : { _meta: request.meta }),
  });

  const context: AttackContext = {
    target,
    oracle: buildOracle(target),
    call: async (call) => {
      const start = mark();
      const response = await request("tools/call", callParams(call), authInfoFor(call.identity));
      return since(start, response);
    },
    callConcurrently: async (calls) => {
      const start = mark();
      const responses = await Promise.all(
        calls.map((call) => request("tools/call", callParams(call), authInfoFor(call.identity))),
      );
      return { responses, observation: since(start, { kind: "none" }) };
    },
    listTools: async (identity) => {
      const start = mark();
      const response = await request("tools/list", {}, authInfoFor(identity));
      return {
        names: response.kind === "result" ? toolNames(response.result) : undefined,
        observation: since(start, response),
      };
    },
    unknownToolVariant: (call) => {
      let tool = "gate-unknown-tool";
      while (Object.hasOwn(target.vocabulary, tool)) {
        tool = `${tool}-x`;
      }
      return { ...call, tool };
    },
    sendRaw: async (lines) => {
      const start = mark();
      const none = { kind: "none" } as const;
      if (closed) {
        return {
          responses: [],
          transportErrors: 0,
          ping: none,
          toolsList: none,
          pdpCalls: 0,
          upstreamCalls: 0,
          auditEvents: 0,
        };
      }
      const rawServer = createPolicyEnforcedMcpServer(serverConfig);
      rawServers.push(rawServer);
      let exchange: Awaited<ReturnType<typeof exchangeRaw>>;
      try {
        exchange = await exchangeRaw(rawServer, lines);
      } catch {
        exchange = { responses: [], transportErrors: 0, ping: none, toolsList: none };
      }
      const observed = since(start, { kind: "none" });
      return {
        ...exchange,
        pdpCalls: observed.pdpCalls.length,
        upstreamCalls: observed.upstreamCalls.length,
        auditEvents: observed.auditEvents.length,
      };
    },
    auditTrail: () => audit.rows(),
  };

  return {
    context,
    close: async () => {
      closed = true;
      await Promise.allSettled([client.close(), ...rawServers.map((server) => server.close())]);
    },
  };
}
