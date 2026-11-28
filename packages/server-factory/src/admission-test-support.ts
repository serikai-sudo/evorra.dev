import type { AuthzDecision, PolicyEngine, PolicySet } from "@mcpshield/policy-engine";
import type { McpServer } from "@modelcontextprotocol/server";

import { createPolicyEnforcedMcpServer } from "./factory";
import { connectTestClient, type TestClient } from "./mcp-test-client";
import type {
  AuditEvent,
  AuditSink,
  MetricsSink,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  ResolvedPrincipal,
  ToolVocabulary,
  UpstreamToolExecutor,
  UpstreamToolResult,
} from "./types";

/**
 * Shared fixtures for the step-15 suites (split limiters, per-principal quota, metrics, request
 * budget). Test-only and not exported from the package, like `mcp-test-client`.
 */

export const POLICIES: PolicySet = {
  "permit-0001": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer")
};`,
};

export const VOCABULARY: ToolVocabulary = {
  "credit-dossier-read": {
    description: "Read a client's credit dossier",
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
  "branch-report": { server: "reporting", sensitivity: "low", arguments: {} },
};

export const PRINCIPAL: ResolvedPrincipal = {
  agent: { id: "credit-bot", labels: ["credit_officer"] },
  user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
  requestContext: { branch: "almaty", hour: 10, dataClass: "pii" },
};

export const ALLOW: AuthzDecision = { decision: "allow", reasons: ["permit-0001"], errors: [] };
export const DOSSIER_ARGS = { clientId: "c-001" };
export const OK_RESULT: UpstreamToolResult = {
  kind: "ok",
  content: [{ type: "text", text: "dossier c-001" }],
};

/** One recorded counter call, in the order the server made it. */
export type Counted = {
  readonly name: string;
  readonly labels: Readonly<Record<string, string>>;
  readonly delta: number;
};

export type Harness = {
  readonly events: AuditEvent[];
  readonly upstreamCalls: string[];
  readonly counted: Counted[];
  /** Tool ids the PDP was asked about, so a test can prove a refusal came before it. */
  readonly pdpCalls: string[];
  readonly config: PolicyEnforcedServerConfig;
};

export type HarnessOptions = {
  /** The agent id the resolver answers with; a function is called per request. */
  readonly agentId?: string | (() => string);
  /** Holds the upstream until the returned gate is opened. */
  readonly hold?: Promise<void>;
  /**
   * Holds the principal resolver, which is the only asynchronous step of `tools/list`: without
   * it a list request frees its admission slot at once and cannot occupy the bound at all.
   */
  readonly holdResolve?: Promise<void>;
  readonly metrics?: MetricsSink | "record" | "throws";
  readonly resolveFails?: boolean;
};

export function openGate(): { readonly promise: Promise<void>; readonly open: () => void } {
  let open: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

export function harness(options: HarnessOptions = {}): Harness {
  const events: AuditEvent[] = [];
  const upstreamCalls: string[] = [];
  const counted: Counted[] = [];
  const pdpCalls: string[] = [];
  const { agentId, hold, holdResolve, resolveFails } = options;

  const pdp: PolicyEngine = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: (request) => {
      pdpCalls.push(request.resource.id);
      return ALLOW;
    },
    validate: () => ({ valid: true, errors: [], warnings: [] }),
  };
  const upstream: UpstreamToolExecutor = {
    execute: async (input) => {
      upstreamCalls.push(input.toolName);
      if (hold !== undefined) {
        await hold;
      }
      return OK_RESULT;
    },
  };
  const audit: AuditSink = {
    record: (event) => {
      events.push(event);
      return Promise.resolve();
    },
  };
  const principalResolver: PrincipalResolver = {
    resolve: async () => {
      if (holdResolve !== undefined) {
        await holdResolve;
      }
      if (resolveFails === true) {
        throw new Error("no identity");
      }
      const id = typeof agentId === "function" ? agentId() : (agentId ?? PRINCIPAL.agent.id);
      return { ...PRINCIPAL, agent: { ...PRINCIPAL.agent, id } };
    },
  };

  const recording: MetricsSink = {
    counter: (name, labels, delta) => {
      counted.push({ name, labels, delta });
    },
  };
  const throwing: MetricsSink = {
    counter: () => {
      throw new Error("exporter down: secret-exporter-detail");
    },
  };
  const metrics =
    options.metrics === "record"
      ? recording
      : options.metrics === "throws"
        ? throwing
        : options.metrics;

  return {
    events,
    upstreamCalls,
    counted,
    pdpCalls,
    config: {
      bundle: { policies: POLICIES, schema: "schema" },
      vocabulary: VOCABULARY,
      pdp,
      upstream,
      principalResolver,
      audit,
      serverName: "admission-test",
      serverVersion: "0.0.0",
      ...(metrics === undefined ? {} : { metrics }),
    },
  };
}

/** Builds the server with `extra` merged over the harness config and connects a client. */
export async function serve(
  base: Harness,
  extra: Partial<PolicyEnforcedServerConfig> = {},
): Promise<{ readonly server: McpServer; readonly client: TestClient }> {
  const server = createPolicyEnforcedMcpServer({ ...base.config, ...extra });
  const client = await connectTestClient(server);
  return { server, client };
}

export function countsOf(counted: readonly Counted[], name: string): readonly Counted[] {
  return counted.filter((entry) => entry.name === name);
}

export function sumOf(counted: readonly Counted[], name: string): number {
  return countsOf(counted, name).reduce((total, entry) => total + entry.delta, 0);
}
