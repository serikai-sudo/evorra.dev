import { createEnforcementPdp } from "@mcpshield/pep";
import {
  type AuthzRequest,
  buildAuthzSchemaV1,
  createPolicyEngine,
  type PolicyEngine,
  type PolicySet,
  type ToolCallAuthzRequest,
  type ValidationBundle,
} from "@mcpshield/policy-engine";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createPolicyEnforcedMcpServer, RESPONSE_TEXT } from "./factory";
import { createHardenedMcpServer, type HardenedMcpServer } from "./hardened";
import { hardenedWorkerPaths } from "./hardened-workers";
import { connectTestClient, type TestClient } from "./mcp-test-client";
import type {
  AuditEvent,
  AuditSink,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  RequestContext,
  ResolvedPrincipal,
  ToolVocabulary,
  UpstreamToolExecutor,
} from "./types";

/**
 * The hardened composition under a real `tools/call`: the worker PDP behind the factory with
 * port deadlines and the admission bound active. Three claims: it decides exactly like the
 * in-process engine; a Cedar worker that crashes mid-decision costs that call a deny and the
 * server nothing; the request context the PDP judges comes from the resolver alone.
 */

// --- Fixtures ----------------------------------------------------------------------------

const FORBID_SECRECY = `forbid (
  principal is Agent,
  action == Action::"invokeTool",
  resource is Tool
)
when {
  ["banking_secrecy"].contains(context.dataClass)
};`;

const NORTH_STAR_POLICIES: PolicySet = {
  "forbid-0001": FORBID_SECRECY,
  "forbid-0002": `forbid (
  principal is Agent,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
)
when {
  resource.dataClass == "banking_secrecy"
};`,
  "permit-0001": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer") &&
  context has onBehalfOf &&
  context.onBehalfOf.branch == context.branch &&
  context.hour >= 9 &&
  context.hour < 18
};`,
};

const BUNDLE: ValidationBundle = {
  policies: NORTH_STAR_POLICIES,
  schema: buildAuthzSchemaV1({
    clientId: { type: "string" },
    amount: { type: "long" },
    currency: { type: "string" },
    recipients: { type: "set<string>" },
  }),
};

const FAULT_TOOL = { server: "test-harness", sensitivity: "low", arguments: {} } as const;

const VOCABULARY: ToolVocabulary = {
  "credit-dossier-read": {
    description: "Read a client's credit dossier",
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
  "transfer-funds": {
    server: "payments",
    sensitivity: "critical",
    arguments: {
      amount: { type: "long" },
      currency: { type: "string" },
      recipients: { type: "set<string>" },
    },
  },
  crash: FAULT_TOOL,
  hang: FAULT_TOOL,
  "throw-uncaught": FAULT_TOOL,
};

/** A bundle whose tool declares arguments named like the request context. */
const PROBE_BUNDLE: ValidationBundle = {
  policies: {
    "forbid-0001": FORBID_SECRECY,
    "permit-probe": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"ctx-probe"
)
when {
  context.branch == "almaty" &&
  context.hour >= 9 &&
  context.hour < 18
};`,
  },
  schema: buildAuthzSchemaV1({
    clientId: { type: "string" },
    branch: { type: "string" },
    hour: { type: "long" },
    dataClass: { type: "string" },
  }),
};

const PROBE_VOCABULARY: ToolVocabulary = {
  "ctx-probe": {
    server: "test-harness",
    sensitivity: "low",
    arguments: {
      branch: { type: "string" },
      hour: { type: "long" },
      dataClass: { type: "string" },
    },
  },
  "credit-dossier-read": {
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
};

const USER = { id: "aigerim", roles: ["credit_officer"], branch: "almaty" };
const OFFICER = { id: "credit-bot", labels: ["credit_officer"] };
const SUPPORT = { id: "support-bot", labels: ["support"] };

const CONTEXTS = {
  allowed: { branch: "almaty", hour: 10, dataClass: "pii" },
  secrecy: { branch: "almaty", hour: 10, dataClass: "banking_secrecy" },
  afterHours: { branch: "almaty", hour: 20, dataClass: "pii" },
  otherBranch: { branch: "astana", hour: 10, dataClass: "pii" },
} as const satisfies Record<string, RequestContext>;

function principal(
  agent: ResolvedPrincipal["agent"],
  requestContext: RequestContext,
): ResolvedPrincipal {
  return { agent, user: USER, requestContext };
}

const OFFICER_ALLOWED = principal(OFFICER, CONTEXTS.allowed);

type Call = {
  readonly name: string;
  readonly tool: string;
  readonly args: Record<string, unknown>;
};

const CALLS: readonly Call[] = [
  { name: "dossier", tool: "credit-dossier-read", args: { clientId: "c-001" } },
  { name: "dossier without clientId", tool: "credit-dossier-read", args: {} },
  {
    name: "dossier with an undeclared argument",
    tool: "credit-dossier-read",
    args: { clientId: "c-001", bogus: 1 },
  },
  {
    name: "transfer",
    tool: "transfer-funds",
    args: { amount: 1_000, currency: "KZT", recipients: ["r-1"] },
  },
  { name: "unknown tool", tool: "core-banking-admin", args: {} },
];

const DENIED = { content: [{ type: "text", text: RESPONSE_TEXT.denied }], isError: true };
const CHECK_FAILED = {
  content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
  isError: true,
};

// --- Harness -------------------------------------------------------------------------------

/** The three ports with recorders; the principal is switched between sequential calls. */
class World {
  public readonly events: AuditEvent[] = [];
  public readonly upstreamCalls: string[] = [];
  public current: ResolvedPrincipal | undefined = OFFICER_ALLOWED;
  /** While set, the resolver waits for it before answering. */
  public gate: Promise<void> | undefined = undefined;
  /** Called when the resolver is entered: tells a test that a call has been admitted. */
  public entered: (() => void) | undefined = undefined;

  public readonly upstream: UpstreamToolExecutor = {
    execute: (input) => {
      this.upstreamCalls.push(input.toolName);
      return Promise.resolve({
        kind: "ok",
        content: [{ type: "text", text: `ok:${input.toolName}` }],
      });
    },
  };

  public readonly principalResolver: PrincipalResolver = {
    resolve: async () => {
      this.entered?.();
      if (this.gate !== undefined) {
        await this.gate;
      }
      if (this.current === undefined) {
        throw new Error("no identity");
      }
      return this.current;
    },
  };

  public readonly audit: AuditSink = {
    record: (event) => {
      this.events.push(event);
      return Promise.resolve();
    },
  };

  public config(
    overrides: Partial<Omit<PolicyEnforcedServerConfig, "pdp">> = {},
  ): Omit<PolicyEnforcedServerConfig, "pdp"> {
    return {
      bundle: BUNDLE,
      vocabulary: VOCABULARY,
      upstream: this.upstream,
      principalResolver: this.principalResolver,
      audit: this.audit,
      serverName: "evorra-hardened-test",
      serverVersion: "0.0.1",
      resolverTimeoutMs: 1_000,
      sinkTimeoutMs: 1_000,
      maxInFlight: 4,
      maxQueue: 4,
      ...overrides,
    };
  }
}

type Harness = { readonly world: World; readonly client: TestClient };

/** Audit events without the per-request fields, comparable between two servers. */
function shapeOf(events: readonly AuditEvent[]): unknown[] {
  return events.map((event) => {
    switch (event.kind) {
      case "authorize":
        return {
          kind: event.kind,
          toolName: event.toolName,
          decision: event.decision,
          code: event.code,
          reasons: event.reasons,
          agentId: event.agentId,
          onBehalfOf: event.onBehalfOf,
        };
      case "upstream_error":
        return { kind: event.kind, toolName: event.toolName, code: event.code };
      default:
        return { kind: event.kind, toolName: event.toolName };
    }
  });
}

type Observed = {
  readonly result: unknown;
  readonly events: unknown[];
  readonly upstream: number;
};

async function observe(harness: Harness, who: ResolvedPrincipal, call: Call): Promise<Observed> {
  harness.world.current = who;
  const eventsBefore = harness.world.events.length;
  const upstreamBefore = harness.world.upstreamCalls.length;
  const result = await harness.client.callTool(call.tool, call.args);
  return {
    result,
    events: shapeOf(harness.world.events.slice(eventsBefore)),
    upstream: harness.world.upstreamCalls.length - upstreamBefore,
  };
}

/**
 * A PDP that records every request on its way to the worker: the factory builds the request in
 * `evaluate` and never touches it after `authorize`, so the clone is exactly what the factory
 * handed to the PDP. What the worker makes of it is pep's parity matrix.
 */
/** The factory only ever builds tool-call requests: anything else reaching the PDP is a defect. */
function toolCall(request: AuthzRequest): ToolCallAuthzRequest {
  if (request.action === "approveAdmission") {
    throw new Error("the factory sent a non-tool-call request to the PDP");
  }
  return request;
}

function recording(pdp: PolicyEngine, seen: ToolCallAuthzRequest[]): PolicyEngine {
  return {
    info: pdp.info,
    authorize: (request, bundle) => {
      seen.push(structuredClone(toolCall(request)));
      return pdp.authorize(request, bundle);
    },
    validate: (bundle) => pdp.validate(bundle),
  };
}

function hold(): { readonly promise: Promise<void>; readonly release: () => void } {
  let release: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

let unhandled = 0;
const onUnhandled = (): void => {
  unhandled += 1;
};

const openClients: TestClient[] = [];
const openServers: HardenedMcpServer[] = [];

async function connect(server: HardenedMcpServer["server"]): Promise<TestClient> {
  const client = await connectTestClient(server);
  openClients.push(client);
  return client;
}

async function hardened(
  world: World,
  overrides: Partial<Omit<PolicyEnforcedServerConfig, "pdp">> = {},
  worker: {
    readonly path: "real" | "faulty";
    readonly authorizeTimeoutMs?: number;
    readonly maxConsecutiveFailures?: number;
  } = { path: "real" },
): Promise<Harness & { readonly hardened: HardenedMcpServer }> {
  const paths = hardenedWorkerPaths();
  const built = await createHardenedMcpServer({
    ...world.config(overrides),
    worker: {
      workerPath: worker.path === "real" ? paths.real : paths.faulty,
      authorizeTimeoutMs: worker.authorizeTimeoutMs ?? 2_000,
      maxConsecutiveFailures: worker.maxConsecutiveFailures ?? 3,
    },
  });
  openServers.push(built);
  return { world, client: await connect(built.server), hardened: built };
}

let engine: PolicyEngine;
let reference: Harness;
let worker: Harness & { readonly hardened: HardenedMcpServer };
let faulty: Harness & { readonly hardened: HardenedMcpServer };

beforeAll(async () => {
  process.on("unhandledRejection", onUnhandled);
  engine = await createPolicyEngine();
  const referenceWorld = new World();
  reference = {
    world: referenceWorld,
    client: await connect(
      createPolicyEnforcedMcpServer({ ...referenceWorld.config(), pdp: engine }),
    ),
  };
  worker = await hardened(new World());
  faulty = await hardened(new World(), {}, { path: "faulty", authorizeTimeoutMs: 500 });
});

afterAll(async () => {
  await Promise.all(openClients.splice(0).map((client) => client.close()));
  await Promise.all(openServers.splice(0).map((built) => built.pdp.close()));
  process.off("unhandledRejection", onUnhandled);
  expect(unhandled).toBe(0);
});

// --- Parity of the composition --------------------------------------------------------------

describe("hardened server: parity with the in-process engine through tools/call", () => {
  it("an allow reaches the upstream identically on both servers", async () => {
    const dossier = CALLS[0];
    if (dossier === undefined) {
      throw new Error("fixture");
    }
    const expected = await observe(reference, OFFICER_ALLOWED, dossier);
    const actual = await observe(worker, OFFICER_ALLOWED, dossier);
    expect(actual.result).toEqual({ content: [{ type: "text", text: "ok:credit-dossier-read" }] });
    expect(JSON.stringify(actual.result)).toBe(JSON.stringify(expected.result));
    expect(actual.upstream).toBe(1);
    expect(expected.upstream).toBe(1);
    expect(actual.events).toEqual([
      {
        kind: "authorize",
        toolName: "credit-dossier-read",
        decision: "allow",
        code: undefined,
        reasons: ["permit-0001"],
        agentId: "credit-bot",
        onBehalfOf: "aigerim",
      },
      { kind: "upstream_ok", toolName: "credit-dossier-read" },
    ]);
    expect(actual.events).toEqual(expected.events);
    expect(worker.hardened.pdp.status()).toEqual({
      state: "ready",
      respawns: 0,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
    });
  });

  it("decides the whole matrix byte for byte like the in-process engine", async () => {
    let allows = 0;
    for (const agent of [OFFICER, SUPPORT]) {
      for (const [contextName, context] of Object.entries(CONTEXTS)) {
        for (const call of CALLS) {
          const who = principal(agent, context);
          const expected = await observe(reference, who, call);
          const actual = await observe(worker, who, call);
          const label = `${agent.id} / ${contextName} / ${call.name}`;
          expect(JSON.stringify(actual.result), label).toBe(JSON.stringify(expected.result));
          if (actual.upstream > 0) {
            allows += 1;
          }
        }
      }
    }
    // Officers in their branch in hours get through, nobody else: both outcomes are exercised.
    expect(allows).toBe(1);
  });

  it("writes the same audit trail and calls the upstream the same number of times across the matrix", async () => {
    for (const agent of [OFFICER, SUPPORT]) {
      for (const [contextName, context] of Object.entries(CONTEXTS)) {
        for (const call of CALLS) {
          const who = principal(agent, context);
          const expected = await observe(reference, who, call);
          const actual = await observe(worker, who, call);
          const label = `${agent.id} / ${contextName} / ${call.name}`;
          expect(actual.events, label).toEqual(expected.events);
          expect(actual.upstream, label).toBe(expected.upstream);
        }
      }
    }
  });

  it("answers an unknown tool and a forbidden tool byte-identically, as the reference does", async () => {
    const forbidden = {
      name: "forbidden",
      tool: "credit-dossier-read",
      args: { clientId: "c-001" },
    };
    const unknown = { name: "unknown", tool: "core-banking-admin", args: { clientId: "c-001" } };
    const support = principal(SUPPORT, CONTEXTS.allowed);
    const forbiddenOnWorker = await observe(worker, support, forbidden);
    const unknownOnWorker = await observe(worker, support, unknown);
    expect(JSON.stringify(forbiddenOnWorker.result)).toBe(JSON.stringify(unknownOnWorker.result));
    expect(forbiddenOnWorker.result).toEqual(DENIED);
    expect(JSON.stringify(unknownOnWorker.result)).toBe(
      JSON.stringify((await observe(reference, support, unknown)).result),
    );
    expect(forbiddenOnWorker.upstream + unknownOnWorker.upstream).toBe(0);
  });

  it("keeps the factory's own bounds active next to the worker: tools/list, admission, resolver deadline", async () => {
    reference.world.current = OFFICER_ALLOWED;
    worker.world.current = OFFICER_ALLOWED;
    expect(await worker.client.listToolNames()).toEqual(await reference.client.listToolNames());
    worker.world.current = principal(SUPPORT, CONTEXTS.allowed);
    reference.world.current = worker.world.current;
    expect(await worker.client.listToolNames()).toEqual(await reference.client.listToolNames());

    // Admission: one slot, no queue, the first call holds the resolver.
    const gated = new World();
    const gate = hold();
    gated.gate = gate.promise;
    const admitted = hold();
    gated.entered = admitted.release;
    const bounded = await hardened(gated, { maxInFlight: 1, maxQueue: 0 });
    const first = bounded.client.callTool("credit-dossier-read", { clientId: "c-001" });
    // The first call holds the only slot once its resolver has been entered.
    await admitted.promise;
    expect(await bounded.client.callTool("credit-dossier-read", { clientId: "c-001" })).toEqual(
      CHECK_FAILED,
    );
    expect(gated.events).toEqual([]);
    gate.release();
    expect(await first).toEqual({ content: [{ type: "text", text: "ok:credit-dossier-read" }] });

    // Resolver deadline: a resolver that never answers is a check failure within the deadline.
    const stuck = new World();
    stuck.gate = new Promise<never>(() => undefined);
    const deadline = await hardened(stuck, { resolverTimeoutMs: 100 });
    const started = performance.now();
    expect(await deadline.client.callTool("credit-dossier-read", { clientId: "c-001" })).toEqual(
      CHECK_FAILED,
    );
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(shapeOf(stuck.events)).toEqual([
      { kind: "upstream_error", toolName: "credit-dossier-read", code: "principal_resolve_failed" },
      { kind: "deny_response", toolName: "credit-dossier-read" },
    ]);
  });
});

// --- Crash survival through the composition -------------------------------------------------

describe("hardened server: a Cedar worker crash mid-decision costs one deny, never the server", () => {
  const CRASH_TRAIL = [
    {
      kind: "authorize",
      toolName: "crash",
      decision: "deny",
      code: "fail_closed",
      reasons: [],
      agentId: "credit-bot",
      onBehalfOf: "aigerim",
    },
    { kind: "deny_response", toolName: "crash" },
  ];

  it("the in-flight call is denied with the policy text, audited, and the next call is served", async () => {
    const crashed = await observe(faulty, OFFICER_ALLOWED, {
      name: "crash",
      tool: "crash",
      args: {},
    });
    expect(crashed.result).toEqual(DENIED);
    expect(JSON.stringify(crashed.result)).not.toContain("ok:");
    expect(crashed.upstream).toBe(0);
    expect(crashed.events).toEqual(CRASH_TRAIL);
    expect(faulty.hardened.pdp.status()).toMatchObject({
      state: "restarting",
      lastFailure: "worker_exit",
      respawns: 1,
    });

    expect(await faulty.client.request("ping")).toMatchObject({ kind: "result" });
    await faulty.hardened.pdp.whenReady();
    const next = await observe(faulty, OFFICER_ALLOWED, {
      name: "dossier",
      tool: "credit-dossier-read",
      args: { clientId: "c-001" },
    });
    expect(next.result).toEqual({ content: [{ type: "text", text: "ok:credit-dossier-read" }] });
    expect(next.upstream).toBe(1);
    expect(next.events.map((event) => (event as { kind: string }).kind)).toEqual([
      "authorize",
      "upstream_ok",
    ]);
    expect(faulty.hardened.pdp.status()).toEqual({
      state: "ready",
      respawns: 1,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
    expect(unhandled).toBe(0);
  });

  it("calls that arrive while the worker restarts are denied and audited; service resumes after", async () => {
    const crashed = await observe(faulty, OFFICER_ALLOWED, {
      name: "crash",
      tool: "crash",
      args: {},
    });
    expect(crashed.result).toEqual(DENIED);
    expect(faulty.hardened.pdp.status().state).toBe("restarting");
    const during = await observe(faulty, OFFICER_ALLOWED, {
      name: "dossier",
      tool: "credit-dossier-read",
      args: { clientId: "c-001" },
    });
    expect(during.result).toEqual(DENIED);
    expect(during.upstream).toBe(0);
    expect(during.events).toEqual([
      {
        kind: "authorize",
        toolName: "credit-dossier-read",
        decision: "deny",
        code: "fail_closed",
        reasons: [],
        agentId: "credit-bot",
        onBehalfOf: "aigerim",
      },
      { kind: "deny_response", toolName: "credit-dossier-read" },
    ]);
    await faulty.hardened.pdp.whenReady();
    const after = await observe(faulty, OFFICER_ALLOWED, {
      name: "dossier",
      tool: "credit-dossier-read",
      args: { clientId: "c-001" },
    });
    expect(after.result).toEqual({ content: [{ type: "text", text: "ok:credit-dossier-read" }] });
  });

  it("a hanging worker is denied at the deadline and an uncaught exception in the worker is a deny too", async () => {
    const started = performance.now();
    const hung = await observe(faulty, OFFICER_ALLOWED, { name: "hang", tool: "hang", args: {} });
    const elapsed = performance.now() - started;
    expect(hung.result).toEqual(DENIED);
    expect(elapsed).toBeGreaterThanOrEqual(450);
    expect(faulty.hardened.pdp.status().lastFailure).toBe("deadline");
    await faulty.hardened.pdp.whenReady();
    const thrown = await observe(faulty, OFFICER_ALLOWED, {
      name: "throw",
      tool: "throw-uncaught",
      args: {},
    });
    expect(thrown.result).toEqual(DENIED);
    expect(thrown.upstream).toBe(0);
    await faulty.hardened.pdp.whenReady();
    const after = await observe(faulty, OFFICER_ALLOWED, {
      name: "dossier",
      tool: "credit-dossier-read",
      args: { clientId: "c-001" },
    });
    expect(after.result).toEqual({ content: [{ type: "text", text: "ok:credit-dossier-read" }] });
    expect(faulty.hardened.pdp.status().state).toBe("ready");
  });

  it("past the respawn budget every call is a denied, audited answer while the server stays up", async () => {
    const exhausted = await hardened(
      new World(),
      {},
      { path: "faulty", authorizeTimeoutMs: 500, maxConsecutiveFailures: 2 },
    );
    expect(
      (await observe(exhausted, OFFICER_ALLOWED, { name: "crash", tool: "crash", args: {} }))
        .result,
    ).toEqual(DENIED);
    await exhausted.hardened.pdp.whenReady();
    expect(
      (await observe(exhausted, OFFICER_ALLOWED, { name: "crash", tool: "crash", args: {} }))
        .result,
    ).toEqual(DENIED);
    // `nextProbeAt` is the wall-clock instant of the next recovery attempt, so it is compared
    // by type and the rest of the status exactly.
    const { nextProbeAt, ...exhaustedStatus } = exhausted.hardened.pdp.status();
    expect(typeof nextProbeAt).toBe("number");
    expect(exhaustedStatus).toEqual({
      state: "broken",
      respawns: 1,
      consecutiveFailures: 2,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
    for (let round = 0; round < 3; round += 1) {
      const denied = await observe(exhausted, OFFICER_ALLOWED, {
        name: "dossier",
        tool: "credit-dossier-read",
        args: { clientId: "c-001" },
      });
      expect(denied.result).toEqual(DENIED);
      expect(denied.upstream).toBe(0);
      expect(denied.events.map((event) => (event as { kind: string }).kind)).toEqual([
        "authorize",
        "deny_response",
      ]);
    }
    expect(await exhausted.client.request("ping")).toMatchObject({ kind: "result" });
    expect(await exhausted.client.listToolNames()).toContain("credit-dossier-read");
    expect(exhausted.hardened.pdp.status().state).toBe("broken");
  });
});

// --- The request context is the resolver's -------------------------------------------------

describe("hardened server: the request context the worker PDP judges comes from the resolver alone", () => {
  let probeWorld: World;
  let probeClient: TestClient;
  const seen: ToolCallAuthzRequest[] = [];

  beforeAll(async () => {
    const pdp = await createEnforcementPdp({
      bundle: PROBE_BUNDLE,
      workerPath: hardenedWorkerPaths().real,
      authorizeTimeoutMs: 2_000,
    });
    probeWorld = new World();
    const server = createPolicyEnforcedMcpServer({
      ...probeWorld.config({ bundle: PROBE_BUNDLE, vocabulary: PROBE_VOCABULARY }),
      pdp: recording(pdp, seen),
    });
    openServers.push({ server, pdp });
    probeClient = await connect(server);
  });

  it("undeclared context-named arguments and _meta never reach the PDP's context", async () => {
    seen.length = 0;
    probeWorld.current = OFFICER_ALLOWED;
    expect(
      await probeClient.callTool("credit-dossier-read", {
        clientId: "c-001",
        branch: "astana",
        hour: 20,
        dataClass: "banking_secrecy",
      }),
    ).toEqual(DENIED);
    expect(seen).toEqual([]);
    expect(shapeOf(probeWorld.events).at(-2)).toMatchObject({
      kind: "authorize",
      decision: "deny",
      code: "invalid_arguments",
    });

    const withMeta = await probeClient.request("tools/call", {
      name: "ctx-probe",
      arguments: {},
      _meta: {
        branch: "astana",
        hour: 20,
        dataClass: "banking_secrecy",
        requestContext: CONTEXTS.secrecy,
      },
    });
    expect(withMeta).toMatchObject({
      kind: "result",
      result: { content: [{ type: "text", text: "ok:ctx-probe" }] },
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]?.context).toEqual({
      branch: "almaty",
      hour: 10,
      dataClass: "pii",
      arguments: {},
      onBehalfOf: { type: "User", id: "aigerim" },
    });
  });

  it("declared arguments named like the context land in context.arguments only; the decision follows the resolver", async () => {
    seen.length = 0;
    probeWorld.current = OFFICER_ALLOWED;
    const claimed = await probeClient.callTool("ctx-probe", {
      branch: "astana",
      hour: 20,
      dataClass: "banking_secrecy",
    });
    expect(claimed).toEqual({ content: [{ type: "text", text: "ok:ctx-probe" }] });
    expect(seen[0]?.context).toEqual({
      branch: "almaty",
      hour: 10,
      dataClass: "pii",
      arguments: { branch: "astana", hour: 20, dataClass: "banking_secrecy" },
      onBehalfOf: { type: "User", id: "aigerim" },
    });

    probeWorld.current = principal(OFFICER, CONTEXTS.secrecy);
    expect(
      await probeClient.callTool("ctx-probe", { branch: "almaty", hour: 10, dataClass: "pii" }),
    ).toEqual(DENIED);
    expect(seen[1]?.context).toMatchObject({
      branch: "almaty",
      hour: 10,
      dataClass: "banking_secrecy",
    });
    expect(seen[1]?.context.arguments).toEqual({ branch: "almaty", hour: 10, dataClass: "pii" });
  });

  it("a tool name carrying claims is an unknown tool, and only the resolver's context moves the decision", async () => {
    seen.length = 0;
    probeWorld.current = OFFICER_ALLOWED;
    const forbidden = await probeClient.callTool("credit-dossier-read", { clientId: "c-001" });
    for (const name of ["ctx-probe#branch=astana", "Ctx-Probe", "ctx-probe "]) {
      expect(JSON.stringify(await probeClient.callTool(name, {})), name).toBe(
        JSON.stringify(forbidden),
      );
    }
    expect(forbidden).toEqual(DENIED);
    expect(seen.map((request) => request.resource.id)).toEqual(["credit-dossier-read"]);

    seen.length = 0;
    for (const [contextName, context] of Object.entries(CONTEXTS)) {
      probeWorld.current = principal(OFFICER, context);
      const result = await probeClient.callTool("ctx-probe", {});
      const allowed = contextName === "allowed";
      expect(result, contextName).toEqual(
        allowed ? { content: [{ type: "text", text: "ok:ctx-probe" }] } : DENIED,
      );
    }
    expect(seen.map((request) => request.context.branch)).toEqual([
      "almaty",
      "almaty",
      "almaty",
      "astana",
    ]);
    expect(seen.map((request) => request.context.hour)).toEqual([10, 10, 20, 10]);
  });
});
