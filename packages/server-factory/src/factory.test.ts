import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import type {
  AuthorizationBundle,
  AuthzDecision,
  AuthzRequest,
  PolicyEngine,
  PolicySet,
  ToolCallAuthzRequest,
} from "@mcpshield/policy-engine";
import type { McpServer } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createPolicyEnforcedMcpServer, RESPONSE_TEXT, ServerFactoryError } from "./factory";
import { connectTestClient, type TestClient } from "./mcp-test-client";
import type {
  AuditEvent,
  AuditSink,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  ResolvedPrincipal,
  ToolVocabulary,
  UpstreamToolExecutor,
  UpstreamToolResult,
} from "./types";

/** The factory only ever builds tool-call requests: anything else reaching the PDP is a defect. */
function toolCall(request: AuthzRequest): ToolCallAuthzRequest {
  if (request.action === "approveAdmission") {
    throw new Error("the factory sent a non-tool-call request to the PDP");
  }
  return request;
}

// --- Fixtures ------------------------------------------------------------------------------

const PERMIT_DOSSIER = `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer")
};`;

const FORBID_SECRECY = `forbid (
  principal is Agent,
  action == Action::"invokeTool",
  resource is Tool
)
when {
  ["banking_secrecy"].contains(context.dataClass)
};`;

const PERMIT_TRANSFER = `permit (principal, action in [Action::"readData", Action::"invokeTool"], resource == Tool::"transfer-funds");`;

const POLICIES: PolicySet = {
  "forbid-0001": FORBID_SECRECY,
  "permit-0001": PERMIT_DOSSIER,
  "permit-0002": PERMIT_TRANSFER,
};

const VOCABULARY: ToolVocabulary = {
  "transfer-funds": {
    server: "payments",
    sensitivity: "critical",
    arguments: {
      amount: { type: "long", required: true },
      currency: { type: "string" },
      recipients: { type: "set<string>" },
      urgent: { type: "boolean" },
      limits: { type: "set<long>" },
      flags: { type: "set<boolean>" },
    },
  },
  "credit-dossier-read": {
    description: "Read a client's credit dossier",
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
  "branch-report": { server: "reporting", sensitivity: "low", arguments: {} },
};

const PRINCIPAL: ResolvedPrincipal = {
  agent: { id: "credit-bot", labels: ["credit_officer"] },
  user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
  requestContext: { branch: "almaty", hour: 10, dataClass: "pii" },
};

const ALLOW: AuthzDecision = { decision: "allow", reasons: ["permit-0001"], errors: [] };
const DENY: AuthzDecision = { decision: "deny", reasons: [], errors: [] };
const OK_RESULT: UpstreamToolResult = {
  kind: "ok",
  content: [{ type: "text", text: "dossier c-001" }],
};

const DOSSIER_ARGS = { clientId: "c-001" };
const DOSSIER_DIGEST = createHash("sha256").update('{"clientId":"c-001"}').digest("hex");
const WHO = { agentId: "credit-bot", onBehalfOf: "aigerim" };

const DENIED_RESULT = {
  content: [{ type: "text", text: RESPONSE_TEXT.denied }],
  isError: true,
};
const CHECK_FAILED_RESULT = {
  content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
  isError: true,
};
const EXECUTION_FAILED_RESULT = {
  content: [{ type: "text", text: RESPONSE_TEXT.executionFailed }],
  isError: true,
};

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Resolves on the first audit event of `kind`; pass `notice` as the fakes' `onEvent`. */
function auditEventOf(kind: AuditEvent["kind"]) {
  let resolve: () => void = () => undefined;
  const seen = new Promise<void>((done) => {
    resolve = done;
  });
  const notice = (event: AuditEvent) => {
    if (event.kind === kind) {
      resolve();
    }
  };
  return { seen, notice };
}

/** Simulates a port or caller that breaks its type contract (untyped JavaScript, a bug). */
function broken(value: unknown): never {
  return value as never;
}

// --- Fakes ---------------------------------------------------------------------------------

type UpstreamInput = Parameters<UpstreamToolExecutor["execute"]>[0];

type Fakes = {
  readonly log: string[];
  readonly pdpCalls: { request: ToolCallAuthzRequest; bundle: AuthorizationBundle }[];
  readonly upstreamCalls: UpstreamInput[];
  readonly events: AuditEvent[];
  readonly contexts: unknown[];
  readonly config: PolicyEnforcedServerConfig;
};

type FakeOptions = {
  readonly decide?: (request: AuthzRequest) => AuthzDecision;
  readonly respond?: (input: UpstreamInput) => Promise<UpstreamToolResult>;
  readonly resolve?: (input: { readonly signal: AbortSignal }) => Promise<ResolvedPrincipal>;
  readonly auditFails?: (event: AuditEvent) => boolean;
  /** The fake sink never settles for these events. */
  readonly auditHangs?: (event: AuditEvent) => boolean;
  /** Called after an event is accepted by the fake sink. */
  readonly onEvent?: (event: AuditEvent) => void;
  /** Called when the fake sink starts hanging on an event. */
  readonly onHang?: (event: AuditEvent) => void;
  readonly policies?: PolicySet;
  readonly vocabulary?: ToolVocabulary;
  readonly upstreamTimeoutMs?: number;
  readonly resolverTimeoutMs?: number;
  readonly sinkTimeoutMs?: number;
  readonly maxInFlight?: number;
  readonly maxQueue?: number;
};

type Bounds = Pick<
  PolicyEnforcedServerConfig,
  "upstreamTimeoutMs" | "resolverTimeoutMs" | "sinkTimeoutMs" | "maxInFlight" | "maxQueue"
>;

/** Only the bounds a test sets reach the config; the others take the factory's defaults. */
function boundsOf(options: FakeOptions): Bounds {
  const bounds: { -readonly [K in keyof Bounds]?: number } = {};
  for (const key of [
    "upstreamTimeoutMs",
    "resolverTimeoutMs",
    "sinkTimeoutMs",
    "maxInFlight",
    "maxQueue",
  ] as const) {
    const value = options[key];
    if (value !== undefined) {
      bounds[key] = value;
    }
  }
  return bounds;
}

function describeEvent(event: AuditEvent): string {
  const detail = event.kind === "authorize" ? `:${event.decision}` : "";
  return `audit:${event.kind}${detail}:${event.requestId}`;
}

function fakes(options: FakeOptions = {}): Fakes {
  const log: string[] = [];
  const pdpCalls: Fakes["pdpCalls"] = [];
  const upstreamCalls: UpstreamInput[] = [];
  const events: AuditEvent[] = [];
  const contexts: unknown[] = [];
  const decide = options.decide ?? (() => ALLOW);
  const respond = options.respond ?? (() => Promise.resolve(OK_RESULT));
  const resolve = options.resolve ?? (() => Promise.resolve(PRINCIPAL));
  const auditFails = options.auditFails ?? (() => false);
  const auditHangs = options.auditHangs ?? (() => false);

  const pdp: PolicyEngine = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: (request, bundle) => {
      pdpCalls.push({ request: toolCall(request), bundle });
      const decision = decide(request);
      log.push(`pdp:${decision.decision}`);
      return decision;
    },
    validate: () => ({ valid: true, errors: [], warnings: [] }),
  };
  const upstream: UpstreamToolExecutor = {
    execute: (input) => {
      upstreamCalls.push(input);
      log.push(`execute:${input.requestId}`);
      return respond(input);
    },
  };
  const audit: AuditSink = {
    record: (event) => {
      if (auditHangs(event)) {
        options.onHang?.(event);
        return new Promise<never>(() => undefined);
      }
      if (auditFails(event)) {
        return Promise.reject(new Error("sink down: secret-sink-detail"));
      }
      events.push(event);
      log.push(describeEvent(event));
      options.onEvent?.(event);
      return Promise.resolve();
    },
  };
  const principalResolver: PrincipalResolver = {
    resolve: ({ transportContext, signal }) => {
      contexts.push(transportContext);
      return resolve({ signal });
    },
  };

  return {
    log,
    pdpCalls,
    upstreamCalls,
    events,
    contexts,
    config: {
      bundle: { policies: options.policies ?? POLICIES, schema: "// schema (fake PDP)" },
      vocabulary: options.vocabulary ?? VOCABULARY,
      pdp,
      upstream,
      principalResolver,
      audit,
      serverName: "evorra-test",
      serverVersion: "1.2.3",
      ...boundsOf(options),
    },
  };
}

const openClients: TestClient[] = [];

async function connect(server: McpServer): Promise<TestClient> {
  const client = await connectTestClient(server);
  openClients.push(client);
  return client;
}

async function harness(options: FakeOptions = {}): Promise<Fakes & { client: TestClient }> {
  const parts = fakes(options);
  const client = await connect(createPolicyEnforcedMcpServer(parts.config));
  return { ...parts, client };
}

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  await Promise.all(openClients.splice(0).map((client) => client.close()));
});

function withoutTimestamp(event: AuditEvent): Record<string, unknown> {
  const { timestamp, ...rest } = event;
  expect(timestamp).toBeInstanceOf(Date);
  return rest;
}

function stderrSpy() {
  return vi.spyOn(process.stderr, "write").mockImplementation(() => true);
}

function stderrLines(spy: ReturnType<typeof stderrSpy>): unknown[] {
  return spy.mock.calls.map(([chunk]) => {
    const line = String(chunk);
    expect(line.endsWith("\n")).toBe(true);
    return JSON.parse(line) as unknown;
  });
}

function at<T>(items: readonly T[], index: number): T {
  const item = items[index];
  if (item === undefined) {
    throw new Error(`no item at ${String(index)}`);
  }
  return item;
}

// --- initialize and config -----------------------------------------------------------------

describe("initialize and config", () => {
  it("serves serverInfo name and version from the config", async () => {
    const { client } = await harness();
    expect(client.initialize).toMatchObject({
      kind: "result",
      result: { serverInfo: { name: "evorra-test", version: "1.2.3" } },
    });
  });

  it("advertises exactly the tools capability", async () => {
    const { client } = await harness();
    expect(client.initialize).toEqual({
      kind: "result",
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "evorra-test", version: "1.2.3" },
      },
    });
  });

  it.each([
    ["upstream", "upstream", null],
    ["upstream", "upstream", {}],
    ["principalResolver", "principalResolver", undefined],
    ["audit", "audit", null],
    ["pdp", "pdp", { authorize: () => DENY }],
  ] as const)("rejects a missing or broken %s port", (_name, field, value) => {
    const { config } = fakes();
    expect(() => createPolicyEnforcedMcpServer({ ...config, [field]: broken(value) })).toThrow(
      new ServerFactoryError(field),
    );
  });

  it.each([
    ["serverName", ""],
    ["serverName", "evorra‮"],
    ["serverVersion", "1.0"],
    ["serverVersion", "v1.0.0"],
    ["upstreamTimeoutMs", 999],
    ["upstreamTimeoutMs", 300_001],
    ["upstreamTimeoutMs", 1_500.5],
    ["resolverTimeoutMs", 99],
    ["resolverTimeoutMs", 300_001],
    ["sinkTimeoutMs", 99],
    ["sinkTimeoutMs", 1_000.5],
    ["maxInFlight", 0],
    ["maxInFlight", 100_001],
    ["maxQueue", -1],
    ["maxQueue", 0.5],
  ] as const)("rejects an invalid %s (%s)", (field, value) => {
    const { config } = fakes();
    const attempt = () => createPolicyEnforcedMcpServer({ ...config, [field]: broken(value) });
    expect(attempt).toThrow(ServerFactoryError);
    expect(attempt).toThrow(`invalid_config: ${field}`);
  });

  it("refuses a bundle the PDP does not validate", () => {
    const { config } = fakes();
    const pdp: PolicyEngine = {
      ...config.pdp,
      validate: () => ({
        valid: false,
        errors: [{ code: "policy_parse_error", severity: "error", message: "x" }],
        warnings: [],
      }),
    };
    expect(() => createPolicyEnforcedMcpServer({ ...config, pdp })).toThrow(
      new ServerFactoryError("bundle"),
    );
  });

  it("refuses a bundle when the PDP validation throws", () => {
    const { config } = fakes();
    const pdp: PolicyEngine = {
      ...config.pdp,
      validate: () => {
        throw new Error("boom");
      },
    };
    expect(() => createPolicyEnforcedMcpServer({ ...config, pdp })).toThrow(
      new ServerFactoryError("bundle"),
    );
  });

  it.each([
    ["a tool name with a space", { "secret tool": VOCABULARY["branch-report"] }],
    [
      "a reserved argument name",
      { t: { server: "s", sensitivity: "l", arguments: { __x: { type: "string" } } } },
    ],
    [
      "an unknown argument type",
      { t: { server: "s", sensitivity: "l", arguments: { a: { type: "decimal" } } } },
    ],
    ["a missing Tool attribute", { t: { sensitivity: "l", arguments: {} } }],
    ["an undeclared key", { t: { server: "s", sensitivity: "l", arguments: {}, owner: "x" } }],
    [
      "a description with a control character",
      { t: { server: "s", sensitivity: "l", arguments: {}, description: "a\u0007b" } },
    ],
  ])("rejects a vocabulary with %s, naming only the field", (_case, vocabulary) => {
    const { config } = fakes();
    const attempt = () =>
      createPolicyEnforcedMcpServer({
        ...config,
        vocabulary: broken(vocabulary),
      });
    expect(attempt).toThrow("invalid_config: vocabulary");
    expect(attempt).not.toThrow(/secret/);
  });

  it("rejects a vocabulary with an own __proto__ key", () => {
    const { config } = fakes();
    const vocabulary = broken(
      JSON.parse('{"__proto__": {"server": "s", "sensitivity": "l", "arguments": {}}}'),
    );
    expect(() => createPolicyEnforcedMcpServer({ ...config, vocabulary })).toThrow(
      new ServerFactoryError("vocabulary"),
    );
  });

  it("keeps the response texts immutable", () => {
    expect(Object.isFrozen(RESPONSE_TEXT)).toBe(true);
  });

  it.each([
    ["resources/list", {}],
    ["prompts/list", {}],
    [
      "completion/complete",
      { ref: { type: "ref/prompt", name: "x" }, argument: { name: "a", value: "b" } },
    ],
  ])("does not serve %s", async (method, params) => {
    const { client } = await harness();
    expect(await client.request(method, params)).toEqual({
      kind: "error",
      code: -32601,
      message: "Method not found",
    });
  });

  it("snapshots the config: later mutation of the caller's objects changes nothing", async () => {
    const vocabulary: Record<string, ToolVocabulary[string]> = { ...VOCABULARY };
    const policies: Record<string, string> = { ...POLICIES };
    const parts = fakes({ vocabulary, policies });
    const client = await connect(createPolicyEnforcedMcpServer(parts.config));
    policies["permit-0003"] = `permit (principal, action, resource);`;
    vocabulary["new-tool"] = { server: "s", sensitivity: "l", arguments: {} };
    expect(await client.listToolNames()).toEqual(["credit-dossier-read", "transfer-funds"]);
    expect(await client.callTool("new-tool")).toEqual(DENIED_RESULT);
  });
});

// --- tools/list ----------------------------------------------------------------------------

describe("tools/list", () => {
  it("lists exactly the tools with an applicable permit, sorted, with their input schemas", async () => {
    const { client } = await harness();
    const listed = await client.request("tools/list");
    expect(listed).toEqual({
      kind: "result",
      result: {
        tools: [
          {
            name: "credit-dossier-read",
            description: "Read a client's credit dossier",
            inputSchema: {
              type: "object",
              properties: { clientId: { type: "string", maxLength: 4096 } },
              required: ["clientId"],
              additionalProperties: false,
            },
          },
          {
            name: "transfer-funds",
            inputSchema: {
              type: "object",
              properties: {
                amount: {
                  type: "integer",
                  minimum: Number.MIN_SAFE_INTEGER,
                  maximum: Number.MAX_SAFE_INTEGER,
                },
                currency: { type: "string", maxLength: 4096 },
                flags: {
                  type: "array",
                  items: { type: "boolean" },
                  uniqueItems: true,
                  maxItems: 1000,
                },
                limits: {
                  type: "array",
                  items: {
                    type: "integer",
                    minimum: Number.MIN_SAFE_INTEGER,
                    maximum: Number.MAX_SAFE_INTEGER,
                  },
                  uniqueItems: true,
                  maxItems: 1000,
                },
                recipients: {
                  type: "array",
                  items: { type: "string", maxLength: 4096 },
                  uniqueItems: true,
                  maxItems: 1000,
                },
                urgent: { type: "boolean" },
              },
              required: ["amount"],
              additionalProperties: false,
            },
          },
        ],
      },
    });
  });

  it("shows every vocabulary tool for a `resource is Tool` permit", async () => {
    const { client } = await harness({
      policies: { "permit-0001": `permit (principal is Agent, action, resource is Tool);` },
    });
    expect(await client.listToolNames()).toEqual([
      "branch-report",
      "credit-dossier-read",
      "transfer-funds",
    ]);
  });

  it('honours a `principal == Agent::"…"` scope', async () => {
    let agentId = "credit-bot";
    const { client } = await harness({
      policies: {
        "permit-0001": `permit (principal == Agent::"report-bot", action, resource == Tool::"branch-report");`,
      },
      resolve: () => Promise.resolve({ ...PRINCIPAL, agent: { id: agentId, labels: [] } }),
    });
    expect(await client.listToolNames()).toEqual([]);
    agentId = "report-bot";
    expect(await client.listToolNames()).toEqual(["branch-report"]);
  });

  it("recognises annotations, comments, bare scopes and action lists", async () => {
    const { client } = await harness({
      policies: {
        a: `@id("dossier") // listed
permit ( // head
  principal, action in [Action::"readData", Action::"invokeTool"], resource == Tool::"credit-dossier-read")
when { context.arguments has clientId };`,
        b: `@advice permit (principal, action, resource == Tool::"branch-report");`,
      },
    });
    expect(await client.listToolNames()).toEqual(["branch-report", "credit-dossier-read"]);
  });

  it.each([
    ["forbid only", `forbid (principal, action, resource);`],
    ["permit on another action", `permit (principal, action == Action::"readData", resource);`],
    [
      "action list without invokeTool",
      `permit (principal, action in [Action::"readData"], resource);`,
    ],
    ["principal in a group", `permit (principal in Group::"x", action, resource);`],
    [
      "namespaced entity type",
      `permit (principal, action, resource == Ns::Tool::"branch-report");`,
    ],
    ["unsupported escape", `permit (principal, action, resource == Tool::"branch\\u{2d}report");`],
    ["malformed head", `permit principal, action, resource;`],
    ["resource is DataResource", `permit (principal, action, resource is DataResource);`],
  ])("hides tools for an unrecognised or non-granting head: %s", async (_case, policy) => {
    const { client } = await harness({ policies: { p: policy } });
    expect(await client.listToolNames()).toEqual([]);
  });

  describe("labels required by a top-level conjunction in `when`", () => {
    const listFor = async (policy: string, labels: readonly string[]) => {
      const { client } = await harness({
        policies: { p: policy },
        resolve: () => Promise.resolve({ ...PRINCIPAL, agent: { id: "bot", labels } }),
      });
      return client.listToolNames();
    };
    const head = `permit (principal, action, resource == Tool::"branch-report")`;

    it("contains(L): hidden without the label, listed with it", async () => {
      const policy = `${head} when { principal.labels.contains("auditor") && context.hour < 18 };`;
      expect(await listFor(policy, ["support"])).toEqual([]);
      expect(await listFor(policy, ["support", "auditor"])).toEqual(["branch-report"]);
    });

    it("containsAll([…]) requires every label; several when clauses add up", async () => {
      const policy = `${head} when { principal.labels.containsAll(["a", "b"]) } when { principal.labels.contains("c") };`;
      expect(await listFor(policy, ["a", "b"])).toEqual([]);
      expect(await listFor(policy, ["a", "c"])).toEqual([]);
      expect(await listFor(policy, ["a", "b", "c"])).toEqual(["branch-report"]);
    });

    it.each([
      [
        "a top-level disjunction",
        `${head} when { principal.labels.contains("x") || context.hour < 9 };`,
      ],
      ["a negated atom", `${head} when { !principal.labels.contains("x") };`],
      ["a nested atom", `${head} when { (principal.labels.contains("x") || false) && true };`],
      ["containsAny", `${head} when { principal.labels.containsAny(["x"]) };`],
      ["an unless clause", `${head} unless { principal.labels.contains("x") };`],
      [
        "an if-then-else whose else branch holds the conjunction",
        `${head} when { if context.hour >= 9 then true else context.hour < 3 && principal.labels.contains("x") };`,
      ],
      [
        "a label with an unsupported escape",
        `${head} when { principal.labels.contains("\\u{78}") };`,
      ],
    ])("ignores labels in %s (over-approximation: listed)", async (_case, policy) => {
      expect(await listFor(policy, [])).toEqual(["branch-report"]);
    });

    it("skips a comment between when and its body", async () => {
      const policy = `${head} when // business hours only\n { principal.labels.contains("x") };`;
      expect(await listFor(policy, [])).toEqual([]);
      expect(await listFor(policy, ["x"])).toEqual(["branch-report"]);
    });

    it.each([
      ["an unbalanced body", `${head} when { (context.hour < 9 };`],
      ["an unterminated string", `${head} when { principal.labels.contains("x) };`],
      ["a clause that is neither when nor unless", `${head} where { true };`],
      ["a missing semicolon", `${head} when { true }`],
    ])("hides the tool for %s", async (_case, policy) => {
      expect(await listFor(policy, ["x"])).toEqual([]);
    });
  });

  it("lists nothing when the principal resolver throws", async () => {
    const { client } = await harness({ resolve: () => Promise.reject(new Error("no token")) });
    expect(await client.listToolNames()).toEqual([]);
  });

  it("lists nothing when the principal resolver returns invalid data", async () => {
    const { client } = await harness({
      resolve: () => Promise.resolve(broken({ agent: { id: "x" } })),
    });
    expect(await client.listToolNames()).toEqual([]);
  });

  it("never calls the PDP and writes no audit records", async () => {
    const { client, pdpCalls, events, contexts } = await harness();
    await client.listToolNames();
    expect(pdpCalls).toEqual([]);
    expect(events).toEqual([]);
    expect(contexts).toHaveLength(1);
  });
});

// --- tools/call ----------------------------------------------------------------------------

describe("tools/call", () => {
  it("happy path: PDP allow, audited, upstream gets the evaluated snapshot", async () => {
    const { client, pdpCalls, upstreamCalls, events, log } = await harness();
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual({
      content: [{ type: "text", text: "dossier c-001" }],
    });

    const { request, bundle } = at(pdpCalls, 0);
    expect(request).toEqual({
      principal: { type: "Agent", id: "credit-bot" },
      action: "invokeTool",
      resource: { type: "Tool", id: "credit-dossier-read" },
      context: {
        branch: "almaty",
        hour: 10,
        dataClass: "pii",
        arguments: DOSSIER_ARGS,
        onBehalfOf: { type: "User", id: "aigerim" },
      },
    });
    expect(bundle).toEqual({
      policies: POLICIES,
      schema: "// schema (fake PDP)",
      entities: [
        { uid: { type: "Agent", id: "credit-bot" }, attrs: { labels: ["credit_officer"] } },
        {
          uid: { type: "User", id: "aigerim" },
          attrs: { roles: ["credit_officer"], branch: "almaty" },
        },
        {
          uid: { type: "Tool", id: "credit-dossier-read" },
          attrs: { server: "core-banking", sensitivity: "high" },
        },
      ],
    });

    const call = at(upstreamCalls, 0);
    expect(call.toolName).toBe("credit-dossier-read");
    expect(call.arguments).toEqual(DOSSIER_ARGS);
    expect(call.arguments).toBe(request.context.arguments);
    expect(Object.isFrozen(call.arguments)).toBe(true);
    expect(call.signal).toBeInstanceOf(AbortSignal);
    expect(call.requestId).toMatch(UUID_V4);

    expect(events.map(withoutTimestamp)).toEqual([
      {
        kind: "authorize",
        requestId: call.requestId,
        toolName: "credit-dossier-read",
        decision: "allow",
        reasons: ["permit-0001"],
        ...WHO,
        argumentsDigest: DOSSIER_DIGEST,
      },
      { kind: "upstream_ok", requestId: call.requestId, toolName: "credit-dossier-read" },
    ]);
    expect(log).toEqual([
      "pdp:allow",
      `audit:authorize:allow:${call.requestId}`,
      `execute:${call.requestId}`,
      `audit:upstream_ok:${call.requestId}`,
    ]);
  });

  it("omits onBehalfOf and the User entity when no user is resolved", async () => {
    const { client, pdpCalls } = await harness({
      resolve: () =>
        Promise.resolve({ agent: PRINCIPAL.agent, requestContext: PRINCIPAL.requestContext }),
    });
    await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    const { request, bundle } = at(pdpCalls, 0);
    expect(request.context).not.toHaveProperty("onBehalfOf");
    expect(bundle.entities.map((entity) => entity.uid.type)).toEqual(["Agent", "Tool"]);
  });

  it("deny: fixed text, no upstream call, authorize and deny_response audited", async () => {
    const { client, upstreamCalls, events } = await harness({
      decide: () => ({ decision: "deny", reasons: ["forbid-0001"], errors: [] }),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    const requestId = at(events, 0).requestId;
    expect(events.map(withoutTimestamp)).toEqual([
      {
        kind: "authorize",
        requestId,
        toolName: "credit-dossier-read",
        decision: "deny",
        reasons: ["forbid-0001"],
        ...WHO,
        argumentsDigest: DOSSIER_DIGEST,
      },
      { kind: "deny_response", requestId, toolName: "credit-dossier-read" },
    ]);
  });

  it("upstream throws: fixed execution-failure text, upstream_failed audited", async () => {
    const { client, events } = await harness({
      respond: () => Promise.reject(new Error("db password=hunter2")),
    });
    const result = await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    expect(result).toEqual(EXECUTION_FAILED_RESULT);
    expect(JSON.stringify(result)).not.toContain("hunter2");
    expect(events.map((event) => event.kind)).toEqual(["authorize", "upstream_error"]);
    expect(at(events, 1)).toMatchObject({ code: "upstream_failed" });
  });

  it("upstream reports an error: its message reaches neither caller nor audit", async () => {
    const { client, events } = await harness({
      respond: () => Promise.resolve({ kind: "error", message: "client c-001 is VIP" }),
    });
    const result = await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    expect(result).toEqual(EXECUTION_FAILED_RESULT);
    expect(at(events, 1)).toMatchObject({
      kind: "upstream_error",
      code: "upstream_reported_error",
    });
    expect(JSON.stringify([result, events])).not.toContain("VIP");
  });

  it.each([
    ["non-text content", { kind: "ok", content: [{ type: "image", data: "x", mimeType: "p" }] }],
    ["an undeclared key", { kind: "ok", content: [], extra: true }],
    ["no object", "ok"],
  ])("upstream returns %s: upstream_invalid_result", async (_case, value) => {
    const { client, events } = await harness({
      respond: () => Promise.resolve(broken(value)),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(
      EXECUTION_FAILED_RESULT,
    );
    expect(at(events, 1)).toMatchObject({ code: "upstream_invalid_result" });
  });

  it("upstream timeout: execution-failure text and upstream_timeout audited", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let started: () => void = () => undefined;
    const isStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const { client, events } = await harness({
      upstreamTimeoutMs: 1_000,
      respond: () => {
        started();
        return new Promise<never>(() => undefined);
      },
    });
    const pending = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await isStarted;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await pending).toEqual(EXECUTION_FAILED_RESULT);
    expect(at(events, 1)).toMatchObject({ kind: "upstream_error", code: "upstream_timeout" });
  });

  it("upstream timeout aborts the signal the upstream received; the default is 30 s", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let signal: AbortSignal | undefined;
    let started: () => void = () => undefined;
    const isStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const { client } = await harness({
      respond: (input) => {
        signal = input.signal;
        started();
        return new Promise<never>(() => undefined);
      },
    });
    const pending = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await isStarted;
    await vi.advanceTimersByTimeAsync(29_999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(signal?.aborted).toBe(true);
    expect(await pending).toEqual(EXECUTION_FAILED_RESULT);
  });

  it("principal resolver throws: check-failed text, PDP and upstream untouched", async () => {
    const { client, pdpCalls, upstreamCalls, events } = await harness({
      resolve: () => Promise.reject(new Error("token expired")),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(CHECK_FAILED_RESULT);
    expect(pdpCalls).toEqual([]);
    expect(upstreamCalls).toEqual([]);
    expect(events.map(withoutTimestamp)).toEqual([
      {
        kind: "upstream_error",
        requestId: at(events, 0).requestId,
        toolName: "credit-dossier-read",
        code: "principal_resolve_failed",
      },
      {
        kind: "deny_response",
        requestId: at(events, 0).requestId,
        toolName: "credit-dossier-read",
      },
    ]);
  });

  it.each([
    [
      "onBehalfOf in requestContext",
      { ...PRINCIPAL, requestContext: { ...PRINCIPAL.requestContext, onBehalfOf: "boss" } },
    ],
    [
      "arguments in requestContext",
      { ...PRINCIPAL, requestContext: { ...PRINCIPAL.requestContext, arguments: {} } },
    ],
    ["hour 24", { ...PRINCIPAL, requestContext: { ...PRINCIPAL.requestContext, hour: 24 } }],
    ["an agent without labels", { ...PRINCIPAL, agent: { id: "credit-bot" } }],
  ])("principal resolver returns %s: check failed", async (_case, principal) => {
    const { client, pdpCalls } = await harness({
      resolve: () => Promise.resolve(broken(principal)),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(CHECK_FAILED_RESULT);
    expect(pdpCalls).toEqual([]);
  });

  it("PDP throws: deny, pdp_failed audited, upstream untouched", async () => {
    const { client, upstreamCalls, events } = await harness({
      decide: () => {
        throw new Error("engine exploded");
      },
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(events.map((event) => event.kind)).toEqual(["upstream_error", "deny_response"]);
    expect(at(events, 0)).toMatchObject({ code: "pdp_failed" });
  });

  it("PDP returns a malformed decision: deny, pdp_failed", async () => {
    const { client, upstreamCalls, events } = await harness({
      decide: () => broken({ decision: "allow" }),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(at(events, 0)).toMatchObject({ kind: "upstream_error", code: "pdp_failed" });
  });

  it.each([
    ["deny", "deny"],
    ["allow (contract violation)", "allow"],
  ] as const)("PDP %s with errors: recorded as a fail-closed deny", async (_case, decision) => {
    const { client, upstreamCalls, events } = await harness({
      decide: () => ({
        decision,
        reasons: [],
        errors: [{ code: "evaluation_error", severity: "error", message: "x" }],
      }),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(at(events, 0)).toMatchObject({
      kind: "authorize",
      decision: "deny",
      code: "fail_closed",
    });
  });

  describe("audit failure is a deny, with a stderr fallback line", () => {
    it("at authorize (allow): upstream is never called", async () => {
      const spy = stderrSpy();
      const { client, upstreamCalls } = await harness({
        auditFails: (event) => event.kind === "authorize",
      });
      expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
      expect(upstreamCalls).toEqual([]);
      const lines = stderrLines(spy);
      expect(lines).toEqual([
        {
          audit_fallback: true,
          kind: "authorize",
          requestId: expect.stringMatching(UUID_V4) as unknown,
          toolName: "credit-dossier-read",
          decision: "allow",
          reasons: ["permit-0001"],
          ...WHO,
          argumentsDigest: DOSSIER_DIGEST,
          timestamp: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/) as unknown,
        },
      ]);
      expect(JSON.stringify(lines)).not.toContain("secret-sink-detail");
    });

    it("at deny_response", async () => {
      const spy = stderrSpy();
      const { client } = await harness({
        decide: () => DENY,
        auditFails: (event) => event.kind === "deny_response",
      });
      expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
      expect(stderrLines(spy)).toMatchObject([{ audit_fallback: true, kind: "deny_response" }]);
    });

    it("at upstream_ok: the upstream content is withheld", async () => {
      const spy = stderrSpy();
      const { client, upstreamCalls } = await harness({
        auditFails: (event) => event.kind === "upstream_ok",
      });
      const result = await client.callTool("credit-dossier-read", DOSSIER_ARGS);
      expect(result).toEqual(DENIED_RESULT);
      expect(upstreamCalls).toHaveLength(1);
      expect(stderrLines(spy)).toMatchObject([{ audit_fallback: true, kind: "upstream_ok" }]);
    });

    it("at upstream_error", async () => {
      const spy = stderrSpy();
      const { client, events } = await harness({
        respond: () => Promise.reject(new Error("down")),
        auditFails: (event) => event.kind === "upstream_error",
      });
      expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
      expect(stderrLines(spy)).toMatchObject([
        { audit_fallback: true, kind: "upstream_error", code: "upstream_failed" },
      ]);
      expect(events.map((event) => event.kind)).toEqual(["authorize", "deny_response"]);
    });
  });

  it("an unknown tool and a forbidden tool get byte-identical answers", async () => {
    const { client, pdpCalls, events } = await harness({ decide: () => DENY });
    const unknown = await client.callTool("core-banking-admin", DOSSIER_ARGS);
    const forbidden = await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    expect(JSON.stringify(unknown)).toBe(JSON.stringify(forbidden));
    expect(unknown).toEqual(DENIED_RESULT);
    expect(pdpCalls).toHaveLength(1);
    expect(withoutTimestamp(at(events, 0))).toMatchObject({
      kind: "authorize",
      toolName: "core-banking-admin",
      decision: "deny",
      reasons: [],
      code: "unknown_tool",
    });
  });

  it("records a malformed requested tool name as [invalid]", async () => {
    const { client, events } = await harness();
    expect(await client.callTool("../../etc\npasswd", {})).toEqual(DENIED_RESULT);
    expect(events.map((event) => event.toolName)).toEqual(["[invalid]", "[invalid]"]);
  });

  it.each([
    ["an undeclared argument", "credit-dossier-read", { clientId: "c-001", extra: 1 }],
    ["a missing required argument", "credit-dossier-read", {}],
    ["a wrong type", "credit-dossier-read", { clientId: 7 }],
    ["a float for long", "transfer-funds", { amount: 10.5 }],
    ["an unsafe integer for long", "transfer-funds", { amount: 2 ** 53 }],
    ["a duplicate set element", "transfer-funds", { amount: 1, recipients: ["a", "a"] }],
    ["an over-long string", "credit-dossier-read", { clientId: "x".repeat(4097) }],
    ["null for a string", "credit-dossier-read", { clientId: null }],
  ])("rejects %s before the PDP", async (_case, tool, args) => {
    const { client, pdpCalls, upstreamCalls, events } = await harness();
    expect(await client.callTool(tool, args)).toEqual(DENIED_RESULT);
    expect(pdpCalls).toEqual([]);
    expect(upstreamCalls).toEqual([]);
    expect(at(events, 0)).toMatchObject({
      kind: "authorize",
      decision: "deny",
      code: "invalid_arguments",
    });
  });

  it("accepts every declared argument type", async () => {
    const { client, upstreamCalls } = await harness();
    const args = {
      amount: 100,
      currency: "KZT",
      recipients: ["a", "b"],
      urgent: true,
      limits: [1, 2],
      flags: [true, false],
    };
    expect(await client.callTool("transfer-funds", args)).toEqual({ content: OK_RESULT.content });
    expect(at(upstreamCalls, 0).arguments).toEqual(args);
  });

  it("records who and what: agent, user and a canonical digest of the evaluated arguments", async () => {
    const { client, events } = await harness();
    await client.callTool("transfer-funds", { currency: "KZT", amount: 5 });
    await client.callTool("transfer-funds", { amount: 5, currency: "KZT" });
    await client.callTool("transfer-funds", { amount: 6, currency: "KZT" });
    const digests = events.flatMap((event) =>
      event.kind === "authorize" ? [event.argumentsDigest] : [],
    );
    const expected = createHash("sha256").update('{"amount":5,"currency":"KZT"}').digest("hex");
    expect(digests.slice(0, 2)).toEqual([expected, expected]);
    expect(digests[2]).not.toBe(expected);
    expect(at(events, 0)).toMatchObject(WHO);
  });

  it("records the agent on pre-PDP denials, without a digest", async () => {
    const { client, events } = await harness();
    await client.callTool("credit-dossier-read", { clientId: 1 });
    expect(withoutTimestamp(at(events, 0))).toEqual({
      kind: "authorize",
      requestId: at(events, 0).requestId,
      toolName: "credit-dossier-read",
      decision: "deny",
      reasons: [],
      code: "invalid_arguments",
      ...WHO,
    });
  });

  it("an allow without a policy id is a fail-closed deny", async () => {
    const { client, upstreamCalls, events } = await harness({
      decide: () => ({ decision: "allow", reasons: [], errors: [] }),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(at(events, 0)).toMatchObject({ decision: "deny", code: "fail_closed" });
  });

  it.each([
    [
      "too many reasons",
      { decision: "deny", reasons: Array.from({ length: 1001 }, String), errors: [] },
    ],
    ["an over-long reason", { decision: "allow", reasons: ["p".repeat(129)], errors: [] }],
  ])("PDP answer with %s: deny, pdp_failed", async (_case, decision) => {
    const { client, upstreamCalls, events } = await harness({ decide: () => broken(decision) });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(at(events, 0)).toMatchObject({ kind: "upstream_error", code: "pdp_failed" });
  });

  it.each([
    ["too many content items", Array.from({ length: 257 }, () => ({ type: "text", text: "x" }))],
    ["too much text", [{ type: "text", text: "x".repeat(4_194_305) }]],
  ])("upstream returns %s: upstream_invalid_result", async (_case, content) => {
    const { client, events } = await harness({
      respond: () => Promise.resolve(broken({ kind: "ok", content })),
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(
      EXECUTION_FAILED_RESULT,
    );
    expect(at(events, 1)).toMatchObject({ code: "upstream_invalid_result" });
  });

  it("hands frozen events to the audit sink", async () => {
    const frozen: boolean[] = [];
    const parts = fakes();
    const client = await connect(
      createPolicyEnforcedMcpServer({
        ...parts.config,
        audit: {
          record: (event) => {
            frozen.push(Object.isFrozen(event) && Object.isFrozen(event.toolName));
            return Promise.resolve();
          },
        },
      }),
    );
    await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await client.callTool("credit-dossier-read", {});
    expect(frozen).toEqual([true, true, true, true]);
  });

  it("client cancellation before the upstream: never executed, request_cancelled", async () => {
    let release: () => void = () => undefined;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    const denied = auditEventOf("deny_response");
    const { client, upstreamCalls, events } = await harness({
      resolve: async () => {
        await released;
        return PRINCIPAL;
      },
      onEvent: denied.notice,
    });
    const { id } = await client.start("tools/call", {
      name: "credit-dossier-read",
      arguments: DOSSIER_ARGS,
    });
    await client.notify("notifications/cancelled", { requestId: id });
    release();
    await denied.seen;
    expect(upstreamCalls).toEqual([]);
    expect(events.map((event) => event.kind)).toEqual([
      "authorize",
      "upstream_error",
      "deny_response",
    ]);
    expect(at(events, 1)).toMatchObject({ code: "request_cancelled" });
  });

  it("client cancellation during the upstream: its signal is aborted, request_cancelled", async () => {
    let signal: AbortSignal | undefined;
    let started: () => void = () => undefined;
    const isStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const failed = auditEventOf("upstream_error");
    const { client, events } = await harness({
      respond: (input) => {
        signal = input.signal;
        started();
        return new Promise<never>(() => undefined);
      },
      onEvent: failed.notice,
    });
    const { id } = await client.start("tools/call", {
      name: "credit-dossier-read",
      arguments: DOSSIER_ARGS,
    });
    await isStarted;
    expect(signal?.aborted).toBe(false);
    await client.notify("notifications/cancelled", { requestId: id });
    await failed.seen;
    expect(signal?.aborted).toBe(true);
    expect(at(events, 1)).toMatchObject({ kind: "upstream_error", code: "request_cancelled" });
  });

  it("issues a unique UUID requestId per call", async () => {
    const { client, events } = await harness();
    for (let index = 0; index < 20; index += 1) {
      await client.callTool("credit-dossier-read", DOSSIER_ARGS);
    }
    const ids = [...new Set(events.map((event) => event.requestId))];
    expect(ids).toHaveLength(20);
    for (const id of ids) {
      expect(id).toMatch(UUID_V4);
    }
  });
});

// --- Port deadlines and admission bounds --------------------------------------------------

describe("port deadlines and admission bounds", () => {
  const fakeTimers = (): void => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  };

  function hold(): { readonly promise: Promise<void>; readonly release: () => void } {
    let release: () => void = () => undefined;
    const promise = new Promise<void>((resolve) => {
      release = resolve;
    });
    return { promise, release };
  }

  /** Audit events without the per-request fields, for comparing two runs byte for byte. */
  function shapeOf(events: readonly AuditEvent[]): Record<string, unknown>[] {
    return events.map((event) => {
      const { requestId, ...rest } = withoutTimestamp(event);
      expect(typeof requestId).toBe("string");
      return rest;
    });
  }

  it("a resolver that misses its deadline is denied exactly like a resolver that fails", async () => {
    fakeTimers();
    const failing = await harness({
      resolve: () => Promise.reject(new Error("token expired")),
    });
    const reference = await failing.client.callTool("credit-dossier-read", DOSSIER_ARGS);

    const started = hold();
    let signal: AbortSignal | undefined;
    let answerLate: (principal: ResolvedPrincipal) => void = () => undefined;
    const hanging = await harness({
      resolverTimeoutMs: 1_000,
      resolve: (input) => {
        signal = input.signal;
        started.release();
        return new Promise<ResolvedPrincipal>((resolve) => {
          answerLate = resolve;
        });
      },
    });
    const pending = hanging.client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await started.promise;
    await vi.advanceTimersByTimeAsync(999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const result = await pending;
    expect(signal?.aborted).toBe(true);
    expect(result).toEqual(CHECK_FAILED_RESULT);
    expect(JSON.stringify(result)).toBe(JSON.stringify(reference));
    expect(hanging.pdpCalls).toEqual([]);
    expect(hanging.upstreamCalls).toEqual([]);
    expect(shapeOf(hanging.events)).toEqual(shapeOf(failing.events));
    expect(shapeOf(hanging.events)).toEqual([
      { kind: "upstream_error", toolName: "credit-dossier-read", code: "principal_resolve_failed" },
      { kind: "deny_response", toolName: "credit-dossier-read" },
    ]);
    // A principal that arrives after the deadline is ignored: no PDP call, no further events.
    answerLate(PRINCIPAL);
    await vi.advanceTimersByTimeAsync(0);
    expect(hanging.pdpCalls).toEqual([]);
    expect(hanging.events).toHaveLength(2);
  });

  it("a sink that hangs at authorize is denied at sinkTimeoutMs with the same fallback line as a failing sink", async () => {
    fakeTimers();
    const spy = stderrSpy();
    const hung = hold();
    const { client, upstreamCalls, events } = await harness({
      sinkTimeoutMs: 1_000,
      auditHangs: (event) => event.kind === "authorize",
      onHang: hung.release,
    });
    const pending = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await hung.promise;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await pending).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(stderrLines(spy)).toEqual([
      {
        audit_fallback: true,
        kind: "authorize",
        requestId: expect.stringMatching(UUID_V4) as unknown,
        toolName: "credit-dossier-read",
        decision: "allow",
        reasons: ["permit-0001"],
        ...WHO,
        argumentsDigest: DOSSIER_DIGEST,
        timestamp: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/) as unknown,
      },
    ]);
    expect(events.map((event) => event.kind)).toEqual(["deny_response"]);
  });

  it("a sink that hangs at upstream_ok withholds the content", async () => {
    fakeTimers();
    const spy = stderrSpy();
    const hung = hold();
    const { client, upstreamCalls } = await harness({
      sinkTimeoutMs: 1_000,
      auditHangs: (event) => event.kind === "upstream_ok",
      onHang: hung.release,
    });
    const pending = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await hung.promise;
    await vi.advanceTimersByTimeAsync(1_000);
    const result = await pending;
    expect(result).toEqual(DENIED_RESULT);
    expect(JSON.stringify(result)).not.toContain("dossier c-001");
    expect(upstreamCalls).toHaveLength(1);
    expect(stderrLines(spy)).toMatchObject([{ audit_fallback: true, kind: "upstream_ok" }]);
  });

  it("a sink that hangs on every event costs a request two deadlines, then denies", async () => {
    fakeTimers();
    const spy = stderrSpy();
    const hung = hold();
    const { client } = await harness({
      sinkTimeoutMs: 1_000,
      auditHangs: () => true,
      onHang: hung.release,
    });
    let settled = false;
    const pending = client.callTool("credit-dossier-read", DOSSIER_ARGS).then((result) => {
      settled = true;
      return result;
    });
    await hung.promise;
    await vi.advanceTimersByTimeAsync(1_000);
    // The authorize record timed out; the deny_response record is now the one hanging.
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await pending).toEqual(DENIED_RESULT);
    expect(stderrLines(spy)).toMatchObject([
      { audit_fallback: true, kind: "authorize" },
      { audit_fallback: true, kind: "deny_response" },
    ]);
  });

  it("beyond maxInFlight and maxQueue a call is turned away at once: check-failed, unaudited", async () => {
    const gate = hold();
    const { client, contexts, pdpCalls, events } = await harness({
      maxInFlight: 1,
      maxQueue: 0,
      resolve: async () => {
        await gate.promise;
        return PRINCIPAL;
      },
    });
    const first = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await vi.waitFor(() => {
      expect(contexts).toHaveLength(1);
    });
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(CHECK_FAILED_RESULT);
    expect(contexts).toHaveLength(1);
    expect(pdpCalls).toEqual([]);
    expect(events).toEqual([]);
    gate.release();
    expect(await first).toEqual({ content: OK_RESULT.content });
    expect(events.map((event) => event.kind)).toEqual(["authorize", "upstream_ok"]);
  });

  it("a queued call waits for a slot and is served in arrival order; the queue itself is bounded", async () => {
    const gate = hold();
    let calls = 0;
    const { client, contexts, events, log } = await harness({
      maxInFlight: 1,
      maxQueue: 1,
      resolve: async () => {
        calls += 1;
        if (calls === 1) {
          await gate.promise;
        }
        return PRINCIPAL;
      },
    });
    const first = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await vi.waitFor(() => {
      expect(contexts).toHaveLength(1);
    });
    const second = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    expect(await client.callTool("credit-dossier-read", DOSSIER_ARGS)).toEqual(CHECK_FAILED_RESULT);
    expect(contexts).toHaveLength(1);
    gate.release();
    expect(await first).toEqual({ content: OK_RESULT.content });
    expect(await second).toEqual({ content: OK_RESULT.content });
    expect(contexts).toHaveLength(2);
    expect(events.map((event) => event.kind)).toEqual([
      "authorize",
      "upstream_ok",
      "authorize",
      "upstream_ok",
    ]);
    expect(at(events, 0).requestId).toBe(at(events, 1).requestId);
    expect(at(events, 2).requestId).toBe(at(events, 3).requestId);
    // The first request's upstream ran before the second request reached the PDP.
    expect(log.indexOf(`execute:${at(events, 0).requestId}`)).toBeLessThan(
      log.lastIndexOf("pdp:allow"),
    );
  });

  it("a request cancelled while waiting in the queue is never admitted", async () => {
    const gate = hold();
    const { client, contexts, events } = await harness({
      maxInFlight: 1,
      maxQueue: 1,
      resolve: async () => {
        await gate.promise;
        return PRINCIPAL;
      },
    });
    const first = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await vi.waitFor(() => {
      expect(contexts).toHaveLength(1);
    });
    const { id } = await client.start("tools/call", {
      name: "credit-dossier-read",
      arguments: DOSSIER_ARGS,
    });
    await client.notify("notifications/cancelled", { requestId: id });
    gate.release();
    expect(await first).toEqual({ content: OK_RESULT.content });
    await vi.waitFor(() => {
      expect(events).toHaveLength(2);
    });
    // The freed slot is handed over on the microtask queue; drain two macrotask turns on top.
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    expect(contexts).toHaveLength(1);
    expect(events.map((event) => event.kind)).toEqual(["authorize", "upstream_ok"]);
  });

  it("tools/list shares the admission bound and answers an empty list when turned away", async () => {
    const gate = hold();
    const { client, contexts } = await harness({
      maxInFlight: 1,
      maxQueue: 0,
      resolve: async () => {
        await gate.promise;
        return PRINCIPAL;
      },
    });
    const first = client.callTool("credit-dossier-read", DOSSIER_ARGS);
    await vi.waitFor(() => {
      expect(contexts).toHaveLength(1);
    });
    expect(await client.listToolNames()).toEqual([]);
    expect(contexts).toHaveLength(1);
    gate.release();
    expect(await first).toEqual({ content: OK_RESULT.content });
    expect(await client.listToolNames()).toContain("credit-dossier-read");
  });
});

// --- Invariants ----------------------------------------------------------------------------

describe("invariants", () => {
  it("bypass (structural): one upstream call site, reachable only through executeAllowed", () => {
    const source = readFileSync(new URL("./factory.ts", import.meta.url), "utf8");
    const count = (needle: string) => source.split(needle).length - 1;
    expect(count("upstream.execute(")).toBe(1);
    expect(count("runUpstream(")).toBe(2);
    expect(count("executeAllowed(")).toBe(2);
    expect(source).toMatch(
      /if \(!allowed \|\| !recorded\) \{\s+return deny\(scope, RESPONSE_TEXT\.denied\);\s+\}\s+if \(scope\.cancel\.aborted\) \{[^}]*\}\s+return executeAllowed\(scope, tool, args\);/,
    );
  });

  it("bypass (runtime): every upstream call follows a PDP allow and its audit record", async () => {
    const scenarios: FakeOptions[] = [
      {},
      { decide: () => DENY },
      { decide: () => ({ decision: "deny", reasons: ["forbid-0001"], errors: [] }) },
      {
        decide: () => {
          throw new Error("x");
        },
      },
      { resolve: () => Promise.reject(new Error("x")) },
      { auditFails: (event) => event.kind === "authorize" },
      { respond: () => Promise.reject(new Error("x")) },
    ];
    const calls: [string, Record<string, unknown>][] = [
      ["credit-dossier-read", DOSSIER_ARGS],
      ["credit-dossier-read", {}],
      ["unknown-tool", DOSSIER_ARGS],
      ["transfer-funds", { amount: 5 }],
    ];
    let executions = 0;
    for (const scenario of scenarios) {
      vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      const { client, log } = await harness(scenario);
      for (const [tool, args] of calls) {
        await client.callTool(tool, args);
      }
      log.forEach((entry, index) => {
        if (entry.startsWith("execute:")) {
          executions += 1;
          const requestId = entry.slice("execute:".length);
          expect(log[index - 1]).toBe(`audit:authorize:allow:${requestId}`);
          expect(log[index - 2]).toBe("pdp:allow");
        }
      });
    }
    expect(executions).toBe(4);
  });

  it("100 deny responses carry no policy ids, reasons, labels, arguments or tool names", async () => {
    const secrets = [
      "forbid-0001",
      "permit-0007",
      "credit_officer",
      "secret-label-x",
      "VALUE-42",
      "credit-dossier-read",
      "transfer-funds",
      "credit-bot",
      "aigerim",
      "almaty",
    ];
    const { client } = await harness({
      decide: () => ({ decision: "deny", reasons: ["forbid-0001", "permit-0007"], errors: [] }),
      resolve: () =>
        Promise.resolve({
          ...PRINCIPAL,
          agent: { id: "credit-bot", labels: ["credit_officer", "secret-label-x"] },
        }),
    });
    const responses: unknown[] = [];
    for (let index = 0; index < 100; index += 1) {
      const variant = index % 4;
      if (variant === 0) {
        responses.push(
          await client.callTool("credit-dossier-read", { clientId: `VALUE-42-${String(index)}` }),
        );
      } else if (variant === 1) {
        responses.push(
          await client.callTool("transfer-funds", { amount: index, currency: "VALUE-42" }),
        );
      } else if (variant === 2) {
        responses.push(await client.callTool(`unknown-${String(index)}`, { clientId: "VALUE-42" }));
      } else {
        responses.push(
          await client.callTool("credit-dossier-read", { clientId: 42, VALUE: "VALUE-42" }),
        );
      }
    }
    expect(responses).toHaveLength(100);
    for (const response of responses) {
      expect(response).toEqual(DENIED_RESULT);
      const serialized = JSON.stringify(response);
      for (const secret of secrets) {
        expect(serialized).not.toContain(secret);
      }
    }
  });

  it("two servers built from the same config behave identically", async () => {
    const parts = fakes({
      decide: (request) => (request.resource.id === "transfer-funds" ? DENY : ALLOW),
    });
    const calls: [string, Record<string, unknown>][] = [
      ["credit-dossier-read", DOSSIER_ARGS],
      ["transfer-funds", { amount: 1 }],
      ["branch-report", {}],
      ["missing", {}],
      ["credit-dossier-read", {}],
    ];
    const runs: { listed: readonly string[]; results: unknown[]; audit: unknown[] }[] = [];
    for (let server = 0; server < 2; server += 1) {
      const client = await connect(createPolicyEnforcedMcpServer(parts.config));
      const before = parts.events.length;
      const listed = await client.listToolNames();
      const results: unknown[] = [];
      for (const [tool, args] of calls) {
        results.push(await client.callTool(tool, args));
      }
      const audit = parts.events.slice(before).map((event) => {
        const { requestId, timestamp, ...rest } = event;
        expect(requestId).toMatch(UUID_V4);
        expect(timestamp).toBeInstanceOf(Date);
        return rest;
      });
      runs.push({ listed, results, audit });
    }
    expect(at(runs, 0).audit.length).toBeGreaterThan(calls.length);
    expect(at(runs, 1)).toEqual(at(runs, 0));
  });
});
