import { generateKeyPairSync, randomUUID } from "node:crypto";

import { createPostgresAuditSink } from "@mcpshield/audit";
import { parseEnv, type EnvSource } from "@mcpshield/config/env";
import type { Database } from "@mcpshield/db";
import { createEd25519Signer, createEd25519Verifier, sealToolManifest } from "@mcpshield/evidence";
import {
  createIdentityPrincipalResolver,
  createIdentitySignerFromKeys,
  createIdentityVerifierFromKeys,
  signToken,
  type IdentityClock,
  type IdentitySigner,
  type IdentityVerifier,
} from "@mcpshield/identity";
import { createEnforcementPdp, type EnforcementPdp } from "@mcpshield/pep";
import type { DataClass } from "@mcpshield/policy-engine";
import {
  buildToolManifest,
  canonicalDigest,
  contentId,
  type SignedToolManifest,
  type ToolBinding,
} from "@mcpshield/security-ir";
import {
  createPolicyEnforcedMcpServer,
  type PolicyEnforcedServerConfig,
} from "@mcpshield/server-factory";
import { createMcpHandler, type McpHttpHandler } from "@modelcontextprotocol/server";
import { z } from "zod";

import { readDatabaseConfig } from "@/env";

import {
  AGENT_BRANCH,
  AGENT_LABEL,
  AGENT_TOOL_DATA_CLASS,
  AGENT_TOOL_NAMES,
  AGENT_TOOLS,
  buildAgentPolicy,
  CONFIRMED_ROLE,
} from "./agent-policy";
import { createAgentUpstream, type AgentUpstream } from "./agent-upstream";
import { sharedDatabase } from "./backend";
import { createIdentityPrincipalResolverAdapter, type RequestProvenance } from "./identity-adapter";
import { createInMemoryMetricsSink, type InMemoryMetrics } from "./metrics-sink";
import { PROVENANCE_HEADERS, readBearerToken, readRequestProvenance } from "./mcp-server";

/**
 * The agent runtime's own policy-enforced MCP server: a second composition beside the bank's, not a
 * widening of it. `./mcp-server` is untouched — its singleton, its handler and its routes behave
 * exactly as before — because the two serve different vocabularies under different rules, and one
 * bundle would have meant either the officer's tools reachable from a chat thread or the chat tools
 * judged by a rule about branch secrecy.
 *
 * What the two share is deliberate and limited to two things: the Postgres pool (`sharedDatabase`
 * keys it by URL, so there is no third pool) and **the same audit chain**. One deployment has one
 * tamper-evident log, and an agent's tool calls and an officer's sit in it in the order they
 * happened — which a second journal could not have shown.
 *
 * What they do not share: the worker PDP (its own thread, its own init bundle), the signed tool
 * manifest, and the identity audience. The audience separation is not cosmetic: a token minted for
 * the agent runtime is refused by `/api/mcp`, and a token the bank minted for an officer is refused
 * here. Passthrough between the two is a binding failure, not a convention.
 */

const WORKER_PATH_VARIABLE = "MCPSHIELD_PEP_WORKER_PATH";

const agentEnvSchema = z.object({
  [WORKER_PATH_VARIABLE]: z.string().min(1).startsWith("/"),
});

/**
 * This runtime's own audience and issuer, as module constants rather than environment variables.
 *
 * The signing key is ephemeral: generated when the composition is built and never leaving the
 * process, so there is no external issuer that could mint for this audience and nothing for a
 * deployment to configure. Making the audience configurable would say the opposite — that someone
 * outside may issue tokens the agent server accepts.
 *
 * The honest limit of this arrangement is recorded in CLAUDE.md: an agent token proves "this
 * runtime asserts this agent id", not "an external identity provider vouched for it". Everything
 * below that claim is still enforced — the signature, the audience, the issuer and the five-minute
 * lifetime are checked by `@mcpshield/identity`, and a call with no token is denied.
 */
export const AGENT_AUDIENCE = "evorra-agent-runtime";
export const AGENT_ISSUER = "evorra-agent-runtime-issuer";

/** The identity the composition mints for, fixed here so the loop cannot claim another. */
export const AGENT_IDENTITY = Object.freeze({
  agentId: "faq-bot",
  labels: Object.freeze([AGENT_LABEL]),
  branch: AGENT_BRANCH,
});

/** Lifetime of a minted token. One tool call takes milliseconds; a minute is already generous. */
const TOKEN_TTL_MS = 60_000;

/**
 * The port deadlines of this composition, chosen so that **one** `tools/call` cannot outlive the
 * loop's deadline for a whole message.
 *
 * The factory's own defaults add up to about 150 seconds in the worst case
 * (`resolverTimeoutMs + 3 x sinkTimeoutMs + upstreamTimeoutMs`, three sink writes because `deny()`
 * records on every path) — five times the runtime's 30-second budget for a message. With those
 * defaults a wedged audit sink would be noticed by the loop rather than by the composition, and
 * the call would still be in flight when the contact was already told a person would take over.
 * Both answers are fail-closed, but only one of them says what actually happened.
 *
 * `maxRequestBudgetMs` makes the sum a checked property of the config rather than a comment: the
 * factory refuses to construct if these four stop adding up. No deadline here is tighter than the
 * audit sink's own statement timeout, so this does not turn a slow write into a spurious denial.
 */
const PORT_DEADLINES = Object.freeze({
  resolverTimeoutMs: 5_000,
  sinkTimeoutMs: 5_000,
  upstreamTimeoutMs: 5_000,
  maxRequestBudgetMs: 25_000,
});

/** The worst case of one call, as `maxRequestBudgetMs` bounds it. Asserted against the loop's budget. */
export const AGENT_CALL_BUDGET_MS = PORT_DEADLINES.maxRequestBudgetMs;

const UPSTREAM_IMPL_VERSION = "1.0.0";

const UPSTREAM_BINDINGS: Readonly<Record<string, { implId: string; version: string }>> =
  Object.freeze(
    Object.fromEntries(
      AGENT_TOOL_NAMES.map((tool) => [
        tool,
        { implId: `agent-${tool}`, version: UPSTREAM_IMPL_VERSION },
      ]),
    ),
  );

function bindings(): { readonly bindings: readonly ToolBinding[] } {
  return {
    bindings: AGENT_TOOL_NAMES.map((tool) => ({
      tool,
      implId: `agent-${tool}`,
      version: UPSTREAM_IMPL_VERSION,
    })),
  };
}

// --- What a call to the agent server looks like -------------------------------------------------

/**
 * One tool call, as the runtime loop asks for it.
 *
 * Note what is **not** here: the agent id, its labels, the branch, the user's roles and the data
 * class. Those are derived by the composition, so the loop's influence on the PDP request is the
 * tool name, the arguments and one bit — whether this contact has been confirmed. A loop that could
 * name its own labels could grant itself a permit, and a loop that could name the data class could
 * step around a `forbid` keyed on it.
 */
export type AgentToolCall = {
  readonly tool: string;
  readonly arguments: Readonly<Record<string, unknown>>;
  /** The conversation's contact pseudonym; becomes `onBehalfOf.userId`. */
  readonly contactRef: string;
  /** Whether the connector has verified this contact. Decides the role, never the role's name. */
  readonly confirmed: boolean;
};

/**
 * What the factory answered, read back into a decision and an outcome. The three refusal texts are
 * fixed by `@mcpshield/server-factory` and carry nothing about the policy, so reading them is the
 * only way a caller can tell a denial from a failure — which is exactly what the factory intends:
 * the client cannot tell an unknown tool from a forbidden one, but it can tell "refused" from
 * "broke".
 */
export type AgentToolOutcome = {
  readonly decision: "allow" | "deny";
  readonly outcome: "ok" | "denied" | "upstream_error" | "resolver_error";
  /** The tool's own answer on success; the factory's fixed refusal text otherwise. */
  readonly text: string;
  readonly traceId: string;
};

const DENIED_TEXT = "Access denied by security policy";
const CHECK_FAILED_TEXT = "Access check failed";
const EXECUTION_FAILED_TEXT = "Tool execution failed";

export type AgentServerUnavailable =
  | "database_absent"
  | "database_invalid"
  | "config_invalid"
  | "evidence_invalid"
  | "identity_invalid"
  | "agent_policy_lift_failed"
  | "agent_policy_lowering_failed"
  | "agent_policy_compile_failed"
  | "agent_policy_mismatch"
  | "manifest_build_failed"
  | "manifest_seal_failed"
  | "manifest_digest_mismatch"
  | "server_config_refused"
  | "worker_unavailable"
  | "composition_failed";

export type AgentMcpServer = {
  /** One `tools/call` through the real factory. Never rejects: every failure is an outcome. */
  readonly invoke: (call: AgentToolCall) => Promise<AgentToolOutcome>;
  /**
   * The same web-standard face `invoke` calls. Exposed so a test can send a request the runtime
   * never would — one with no token, or one signed by another key — and see identity refuse it.
   * The loop cannot reach it: `AgentToolPort` carries `invoke` and `tools` and nothing else.
   */
  readonly handler: McpHttpHandler;
  /** The tools this server knows, for the model's prompt. Not a security boundary. */
  readonly tools: readonly string[];
  readonly pdp: EnforcementPdp;
  readonly metrics: InMemoryMetrics;
  readonly upstream: AgentUpstream;
  readonly manifest: SignedToolManifest;
  readonly db: Database;
  readonly irId: string;
  readonly close: () => Promise<void>;
};

export type AgentServerResult =
  | { readonly ok: true; readonly server: AgentMcpServer }
  | { readonly ok: false; readonly code: AgentServerUnavailable };

export type AgentServerOverrides = {
  readonly source?: EnvSource;
  /** Identity derives `requestContext.hour` from this; injected so a test does not drift. */
  readonly identityNow?: IdentityClock;
};

// --- Composition --------------------------------------------------------------------------------

/** Never rejects: a rejected promise would be remembered by the singleton and answered as a 500. */
export async function createAgentMcpServer(
  overrides: AgentServerOverrides = {},
): Promise<AgentServerResult> {
  try {
    return await compose(overrides);
  } catch {
    return { ok: false, code: "composition_failed" };
  }
}

async function compose(overrides: AgentServerOverrides): Promise<AgentServerResult> {
  const source = overrides.source ?? process.env;

  const database = readDatabaseConfig(source);
  if (database.kind === "absent") {
    return { ok: false, code: "database_absent" };
  }
  if (database.kind === "invalid") {
    return { ok: false, code: "database_invalid" };
  }

  let config: z.output<typeof agentEnvSchema>;
  try {
    config = parseEnv(agentEnvSchema, source);
  } catch {
    return { ok: false, code: "config_invalid" };
  }

  const evidenceSigner = createEd25519Signer(source);
  const evidenceVerifier = createEd25519Verifier(source);
  if (!evidenceSigner.ok || !evidenceVerifier.ok) {
    return { ok: false, code: "evidence_invalid" };
  }

  // The issuer of this runtime's tokens. The private key stays in this closure for the life of the
  // process: nothing returns it, nothing logs it, and no environment variable holds it.
  const issuer = ephemeralIssuer();
  if (issuer === undefined) {
    return { ok: false, code: "identity_invalid" };
  }

  const built = await buildAgentPolicy();
  if (!built.ok) {
    return { ok: false, code: built.code };
  }
  const policy = built.policy;
  const irId = contentId("ir", policy.ir);

  const manifestSpec = buildToolManifest(policy.ir, bindings());
  if (!manifestSpec.ok) {
    return { ok: false, code: "manifest_build_failed" };
  }
  const sealed = sealToolManifest(manifestSpec.spec, {
    signer: evidenceSigner.signer,
    clock: { now: () => new Date() },
  });
  if (!sealed.ok) {
    return { ok: false, code: "manifest_seal_failed" };
  }
  if (manifestSpec.spec.cedarBundleDigest !== canonicalDigest(policy.bundle)) {
    return { ok: false, code: "manifest_digest_mismatch" };
  }

  const identity = createIdentityPrincipalResolver({
    verifier: issuer.verifier,
    expectedAudience: AGENT_AUDIENCE,
    trustedIssuers: [AGENT_ISSUER],
    ...(overrides.identityNow === undefined ? {} : { now: overrides.identityNow }),
  });
  // The same adapter and the same readers as the bank's composition: the token and the provenance
  // come off the HTTP request, and `hour` is not read from the transport at all.
  const principalResolver = createIdentityPrincipalResolverAdapter({
    identity,
    extractToken: readBearerToken,
    extractContext: readRequestProvenance,
  });

  const db = sharedDatabase(database.value);
  const metrics = createInMemoryMetricsSink();
  const upstream = createAgentUpstream();

  let pdp: EnforcementPdp;
  try {
    pdp = await createEnforcementPdp({
      bundle: policy.bundle,
      workerPath: config[WORKER_PATH_VARIABLE],
    });
  } catch {
    return { ok: false, code: "worker_unavailable" };
  }

  const serverConfig: PolicyEnforcedServerConfig = {
    bundle: policy.bundle,
    vocabulary: AGENT_TOOLS,
    pdp,
    upstream: upstream.executor,
    principalResolver,
    audit: createPostgresAuditSink({ db, timeoutMs: 5_000 }),
    metrics: metrics.sink,
    manifest: sealed.manifest,
    manifestVerifier: evidenceVerifier.verifier,
    irHash: irId,
    upstreamBindings: UPSTREAM_BINDINGS,
    ...PORT_DEADLINES,
    serverName: "evorra-agent",
    serverVersion: "0.1.0",
  };

  try {
    createPolicyEnforcedMcpServer(serverConfig);
  } catch {
    await pdp.close();
    return { ok: false, code: "server_config_refused" };
  }

  const handler = createMcpHandler(() => createPolicyEnforcedMcpServer(serverConfig), {
    responseMode: "json",
  });

  return {
    ok: true,
    server: Object.freeze({
      invoke: (call: AgentToolCall): Promise<AgentToolOutcome> =>
        invokeThrough(handler, issuer.signer, call, overrides.identityNow),
      handler,
      tools: AGENT_TOOL_NAMES,
      pdp,
      metrics,
      upstream,
      manifest: sealed.manifest,
      db,
      irId,
      close: async (): Promise<void> => {
        const outcomes = await Promise.allSettled([handler.close(), pdp.close()]);
        if (outcomes.some((outcome) => outcome.status === "rejected")) {
          throw new Error("agent_server_close_failed");
        }
      },
    }),
  };
}

/** One Ed25519 pair for this process's token issuer. The private key never leaves the closure. */
function ephemeralIssuer():
  { readonly signer: IdentitySigner; readonly verifier: IdentityVerifier } | undefined {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signer = createIdentitySignerFromKeys({
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  const verifier = createIdentityVerifierFromKeys({
    publicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
  return signer.ok && verifier.ok
    ? { signer: signer.signer, verifier: verifier.verifier }
    : undefined;
}

// --- One call through the real factory ----------------------------------------------------------

/**
 * A `tools/call` over the handler's own web-standard face. **Not** an in-memory MCP transport: the
 * identity adapter reads the bearer token off `ctx.http.req.headers`, and an in-memory transport
 * carries no HTTP request, so the token would never reach the resolver and this composition would
 * need a second adapter — a divergence from `./mcp-server` exactly where there must be none.
 *
 * `handler.fetch` is an ordinary function call: no socket, no listener, no network. Everything
 * below it is the production path — admission, the resolver, the worker PDP, the audit record and
 * only then the upstream.
 */
async function invokeThrough(
  handler: McpHttpHandler,
  signer: IdentitySigner,
  call: AgentToolCall,
  now: IdentityClock | undefined,
): Promise<AgentToolOutcome> {
  const traceId = randomUUID();
  const minted = mintToken(signer, call, now);
  if (minted === undefined) {
    // The runtime could not even assert who it is; that is a check failure, not a denial.
    return outcome("deny", "resolver_error", CHECK_FAILED_TEXT, traceId);
  }
  const provenance = agentProvenanceFor(call.tool);
  const response = await handler.fetch(
    new Request("http://127.0.0.1/agent/mcp", {
      method: "POST",
      headers: new Headers({
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        authorization: `Bearer ${minted}`,
        [PROVENANCE_HEADERS.branch]: provenance.branch,
        [PROVENANCE_HEADERS.dataClass]: provenance.dataClass,
      }),
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: traceId,
        method: "tools/call",
        params: {
          name: call.tool,
          arguments: agentArgumentsFor(call.tool, call.arguments, call.contactRef),
        },
      }),
    }),
  );
  return agentOutcomeOf(await response.text(), traceId);
}

function outcome(
  decision: AgentToolOutcome["decision"],
  result: AgentToolOutcome["outcome"],
  text: string,
  traceId: string,
): AgentToolOutcome {
  return Object.freeze({ decision, outcome: result, text, traceId });
}

/**
 * The data class and the branch of a call, derived from the tool. The loop never supplies them: a
 * `forbid` keyed on the class would otherwise be escapable by claiming a lower one, and the branch
 * is what the permit on lead creation compares against the contact's own.
 */
export function agentProvenanceFor(tool: string): RequestProvenance {
  const declared: unknown = Object.getOwnPropertyDescriptor(AGENT_TOOL_DATA_CLASS, tool)?.value;
  // An undeclared tool gets the most restrictive class this vocabulary uses. It will be refused as
  // an unknown tool either way, and a permissive default would be the wrong thing to be wrong by.
  const dataClass: DataClass = isDataClass(declared) ? declared : "pii";
  return { branch: AGENT_IDENTITY.branch, dataClass };
}

function isDataClass(value: unknown): value is DataClass {
  return value === "public" || value === "internal" || value === "pii";
}

/**
 * The argument naming the contact, which the composition owns rather than the model.
 *
 * `crm.lead.create` declares `contactRef`, and the model chooses the arguments — so without this
 * the model could register a lead against **another** contact's reference while the token still
 * said it was acting for this one. The upstream port the factory offers carries the arguments and
 * not the resolved principal, so the upstream cannot tell the difference; the one place that knows
 * both is here.
 *
 * Overwritten rather than refused, deliberately: a refusal would happen before the factory and
 * would therefore leave nothing in the audit chain, while an overwrite lets the call proceed and be
 * recorded — with `argumentsDigest` over the corrected arguments, which is what actually ran.
 */
const CONTACT_ARGUMENT = "contactRef";

export function agentArgumentsFor(
  tool: string,
  requested: Readonly<Record<string, unknown>>,
  contactRef: string,
): Readonly<Record<string, unknown>> {
  const declared: unknown = Object.getOwnPropertyDescriptor(AGENT_TOOLS, tool)?.value;
  if (typeof declared !== "object" || declared === null) {
    return requested;
  }
  const args: unknown = Object.getOwnPropertyDescriptor(declared, "arguments")?.value;
  if (typeof args !== "object" || args === null) {
    return requested;
  }
  if (Object.getOwnPropertyDescriptor(args, CONTACT_ARGUMENT) === undefined) {
    return requested;
  }
  return Object.freeze({ ...requested, [CONTACT_ARGUMENT]: contactRef });
}

function mintToken(
  signer: IdentitySigner,
  call: AgentToolCall,
  now: IdentityClock | undefined,
): string | undefined {
  const issuedAt = now === undefined ? Date.now() : now();
  if (!Number.isSafeInteger(issuedAt)) {
    return undefined;
  }
  const result = signToken(
    {
      iss: AGENT_ISSUER,
      sub: AGENT_IDENTITY.agentId,
      aud: AGENT_AUDIENCE,
      iat: issuedAt,
      exp: issuedAt + TOKEN_TTL_MS,
      scopes: [],
      onBehalfOf: {
        userId: call.contactRef,
        // Confirmation decides whether the contact holds the role; it never names it. The loop
        // cannot invent a role, so it cannot reach the permit that requires one.
        roles: call.confirmed ? [CONFIRMED_ROLE] : [],
        branch: AGENT_IDENTITY.branch,
      },
      delegationDepth: 0,
      agentLabels: AGENT_IDENTITY.labels,
      jti: randomUUID(),
    },
    signer,
  );
  return result.ok ? result.token : undefined;
}

/**
 * Reads the handler's answer. A Streamable HTTP reply is either one JSON body or an SSE stream
 * whose `data:` frames carry the messages, and this client announces it accepts both.
 */
export function agentOutcomeOf(body: string, traceId: string): AgentToolOutcome {
  const message = parseBody(body);
  if (message === undefined) {
    return outcome("deny", "resolver_error", CHECK_FAILED_TEXT, traceId);
  }
  const result: unknown =
    typeof message === "object" && message !== null
      ? Object.getOwnPropertyDescriptor(message, "result")?.value
      : undefined;
  if (typeof result !== "object" || result === null) {
    // A JSON-RPC error rather than a tool result: malformed parameters, or a method that is not
    // served. No decision was reached, so it is a check failure.
    return outcome("deny", "resolver_error", CHECK_FAILED_TEXT, traceId);
  }
  const text = firstText(Object.getOwnPropertyDescriptor(result, "content")?.value);
  if (Object.getOwnPropertyDescriptor(result, "isError")?.value !== true) {
    return outcome("allow", "ok", text, traceId);
  }
  switch (text) {
    case DENIED_TEXT:
      return outcome("deny", "denied", text, traceId);
    case EXECUTION_FAILED_TEXT:
      // The policy allowed it and the upstream broke: the audit chain already holds the allow.
      return outcome("allow", "upstream_error", text, traceId);
    case CHECK_FAILED_TEXT:
    default:
      // Identity failed, or admission turned the request away. Either way nothing was decided.
      return outcome("deny", "resolver_error", CHECK_FAILED_TEXT, traceId);
  }
}

function firstText(content: unknown): string {
  if (!Array.isArray(content)) {
    return "";
  }
  const first: unknown = content[0];
  if (typeof first !== "object" || first === null) {
    return "";
  }
  const text: unknown = (first as { text?: unknown }).text;
  return typeof text === "string" ? text : "";
}

function parseBody(text: string): unknown {
  if (text === "") {
    return undefined;
  }
  try {
    if (!text.startsWith("event:") && !text.startsWith("data:")) {
      return JSON.parse(text) as unknown;
    }
    const frames = text
      .split("\n")
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice("data:".length).trim())
      .filter((payload) => payload !== "");
    const last = frames.at(-1);
    return last === undefined ? undefined : (JSON.parse(last) as unknown);
  } catch {
    return undefined;
  }
}

// --- Process singleton --------------------------------------------------------------------------

let instance: Promise<AgentServerResult> | undefined;

/** The agent composition for this process, built once. A failure is remembered too. */
export function getAgentMcpServer(): Promise<AgentServerResult> {
  instance ??= createAgentMcpServer();
  return instance;
}
