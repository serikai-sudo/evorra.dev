import { describe, expect, it } from "vitest";

import { type CedarPort, loadCedar } from "./cedar-adapter";
import { createEngine, createPolicyEngine } from "./engine";
import { buildAuthzSchemaV1 } from "./schema-v1";
import type {
  AgentRef,
  ArgumentValue,
  AuthorizationBundle,
  AuthzContext,
  AuthzRequest,
  DataResourceRef,
  EntityStore,
  PolicySet,
  ToolCallAuthzRequest,
  ToolRef,
  UserRef,
} from "./types";

// --- Fixtures ----------------------------------------------------------------------

const schema = buildAuthzSchemaV1({
  amount: { type: "long" },
  currency: { type: "string" },
  recipients: { type: "set<string>" },
});

const paymentsBot: AgentRef = { type: "Agent", id: "payments-bot" };
const supportBot: AgentRef = { type: "Agent", id: "support-bot" };
const alice: UserRef = { type: "User", id: "alice" };
const transferFunds: ToolRef = { type: "Tool", id: "transfer-funds" };
const clientProfiles: DataResourceRef = { type: "DataResource", id: "client-profiles" };
const cardVault: DataResourceRef = { type: "DataResource", id: "card-vault" };

const entities: EntityStore = [
  { uid: paymentsBot, attrs: { labels: ["payments"] } },
  { uid: supportBot, attrs: { labels: ["support"] } },
  { uid: alice, attrs: { roles: ["teller"], branch: "almaty" } },
  { uid: transferFunds, attrs: { server: "core-banking", sensitivity: "high" } },
  { uid: clientProfiles, attrs: { dataClass: "pii", branch: "almaty" } },
  { uid: cardVault, attrs: { dataClass: "banking_secrecy", branch: "almaty" } },
];

/** Real Cedar policies used across the scenarios. */
const POLICIES = {
  // RBAC + on-behalf-of: payments agent, acting for a teller of the same branch.
  permitTransferForTellers: `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"transfer-funds"
)
when {
  principal.labels.contains("payments") &&
  context has onBehalfOf &&
  context.onBehalfOf.roles.contains("teller") &&
  context.onBehalfOf.branch == context.branch
};`,

  // ABAC on tool-call arguments.
  permitSmallKztTransfers: `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"transfer-funds"
)
when {
  principal.labels.contains("payments") &&
  context.arguments has amount &&
  context.arguments.amount <= 1000000 &&
  context.arguments has currency &&
  context.arguments.currency == "KZT"
};`,

  // Time restriction: only the caller-supplied hour is used.
  forbidOutsideBusinessHours: `forbid (principal, action, resource)
unless { context.hour >= 9 && context.hour < 18 };`,

  // Branch-scoped data access.
  permitSupportReadsOwnBranch: `permit (
  principal is Agent,
  action == Action::"readData",
  resource is DataResource
)
when {
  principal.labels.contains("support") &&
  resource.branch == context.branch
};`,

  // Data classification guard.
  forbidBankingSecrecy: `forbid (
  principal,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
)
when { resource.dataClass == "banking_secrecy" };`,

  permitAll: `permit (principal, action, resource);`,

  // Statically valid, but overflows at runtime for every hour >= 2.
  forbidOverflowing: `forbid (principal, action, resource)
when { context.hour * 9223372036854775807 > 0 };`,
} as const;

const baseContext: AuthzContext = {
  branch: "almaty",
  hour: 10,
  dataClass: "internal",
  arguments: {},
};

function transferRequest(context: Partial<AuthzContext> = {}): ToolCallAuthzRequest {
  return {
    principal: paymentsBot,
    action: "invokeTool",
    resource: transferFunds,
    context: { ...baseContext, ...context },
  };
}

function readRequest(resource: DataResourceRef): AuthzRequest {
  return { principal: supportBot, action: "readData", resource, context: baseContext };
}

function bundle(
  policies: PolicySet,
  overrides: Partial<AuthorizationBundle> = {},
): AuthorizationBundle {
  return { policies, entities, schema, ...overrides };
}

const engine = await createPolicyEngine();

// --- Required scenarios ---------------------------------------------------------------

describe("authorize: decisions", () => {
  it("(1) allows when a matching permit applies", () => {
    const decision = engine.authorize(
      transferRequest({ onBehalfOf: alice }),
      bundle({ "permit-transfer-for-tellers": POLICIES.permitTransferForTellers }),
    );
    expect(decision).toEqual({
      decision: "allow",
      reasons: ["permit-transfer-for-tellers"],
      errors: [],
    });
  });

  it("(2) denies by default with an empty policy set", () => {
    expect(engine.authorize(transferRequest({ onBehalfOf: alice }), bundle({}))).toEqual({
      decision: "deny",
      reasons: [],
      errors: [],
    });
  });

  it("(2b) denies by default when no permit matches", () => {
    const decision = engine.authorize(
      transferRequest(), // no onBehalfOf: the teller condition cannot hold
      bundle({ "permit-transfer-for-tellers": POLICIES.permitTransferForTellers }),
    );
    expect(decision).toEqual({ decision: "deny", reasons: [], errors: [] });
  });

  it("(3) forbid overrides permit", () => {
    const policies = {
      "permit-all": POLICIES.permitAll,
      "forbid-outside-business-hours": POLICIES.forbidOutsideBusinessHours,
    };
    expect(engine.authorize(transferRequest({ hour: 22 }), bundle(policies))).toEqual({
      decision: "deny",
      reasons: ["forbid-outside-business-hours"],
      errors: [],
    });
    expect(engine.authorize(transferRequest({ hour: 10 }), bundle(policies))).toEqual({
      decision: "allow",
      reasons: ["permit-all"],
      errors: [],
    });
  });

  describe("(4) ABAC on tool-call arguments", () => {
    const policies = { "permit-small-kzt-transfers": POLICIES.permitSmallKztTransfers };

    it("allows when the arguments satisfy the policy", () => {
      const decision = engine.authorize(
        transferRequest({ arguments: { amount: 500_000, currency: "KZT" } }),
        bundle(policies),
      );
      expect(decision).toEqual({
        decision: "allow",
        reasons: ["permit-small-kzt-transfers"],
        errors: [],
      });
    });

    it.each([
      ["amount above the limit", { amount: 5_000_000, currency: "KZT" }],
      ["wrong currency", { amount: 500_000, currency: "USD" }],
      ["missing amount", { currency: "KZT" }],
    ])("denies on %s", (_label, args) => {
      expect(engine.authorize(transferRequest({ arguments: args }), bundle(policies))).toEqual({
        decision: "deny",
        reasons: [],
        errors: [],
      });
    });

    it("denies an argument that the schema does not declare (closed record)", () => {
      const decision = engine.authorize(
        transferRequest({ arguments: { amount: 1, currency: "KZT", iban: "KZ00XXXX" } }),
        bundle(policies),
      );
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => e.code)).toEqual(["request_error"]);
    });
  });

  describe("(5) data classification", () => {
    const policies = {
      "permit-support-reads-own-branch": POLICIES.permitSupportReadsOwnBranch,
      "forbid-banking-secrecy": POLICIES.forbidBankingSecrecy,
    };

    it("denies banking_secrecy data even when a permit matches", () => {
      expect(engine.authorize(readRequest(cardVault), bundle(policies))).toEqual({
        decision: "deny",
        reasons: ["forbid-banking-secrecy"],
        errors: [],
      });
    });

    it("allows pii data of the same branch (control)", () => {
      expect(engine.authorize(readRequest(clientProfiles), bundle(policies))).toEqual({
        decision: "allow",
        reasons: ["permit-support-reads-own-branch"],
        errors: [],
      });
    });
  });

  it("(6) fails closed on a malformed policy, even next to a matching permit", () => {
    const decision = engine.authorize(
      transferRequest(),
      bundle({ broken: "permit (principal, action resource);", "permit-all": POLICIES.permitAll }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.reasons).toEqual([]);
    expect(decision.errors).toHaveLength(1);
    expect(decision.errors[0]).toMatchObject({
      code: "policy_parse_error",
      severity: "error",
      policyId: "broken",
    });
  });

  describe("(8) unknown entities deny (Cedar alone would allow `permit-all`)", () => {
    const policies = { "permit-all": POLICIES.permitAll };

    it("denies an unknown principal", () => {
      const decision = engine.authorize(
        { ...transferRequest(), principal: { type: "Agent", id: "ghost-agent" } },
        bundle(policies),
      );
      expect(decision).toEqual({
        decision: "deny",
        reasons: [],
        errors: [
          {
            code: "unknown_entity",
            severity: "error",
            message: "principal entity is not present in the entity store",
            path: "principal",
          },
        ],
      });
    });

    it("denies an unknown resource", () => {
      const withoutTool = entities.filter((entity) => entity.uid.id !== transferFunds.id);
      const decision = engine.authorize(
        transferRequest(),
        bundle(policies, { entities: withoutTool }),
      );
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => e.path)).toEqual(["resource"]);
    });

    it("denies an unknown on-behalf-of user", () => {
      const decision = engine.authorize(
        transferRequest({ onBehalfOf: { type: "User", id: "mallory" } }),
        bundle(policies),
      );
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => e.path)).toEqual(["context.onBehalfOf"]);
    });
  });
});

describe("validate", () => {
  it("(7) catches a type error in a policy against the schema", () => {
    const result = engine.validate({
      schema,
      policies: {
        "sensitivity-as-number": `permit (principal, action == Action::"invokeTool", resource)
when { resource.sensitivity > 3 };`,
      },
    });
    expect(result.valid).toBe(false);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toMatchObject({
      code: "policy_validation_error",
      severity: "error",
      policyId: "sensitivity-as-number",
    });
  });

  it("(7b) requires a `has` guard for optional arguments", () => {
    const result = engine.validate({
      schema,
      policies: {
        "unguarded-amount": `permit (principal, action == Action::"invokeTool", resource)
when { context.arguments.amount <= 1000 };`,
      },
    });
    expect(result.valid).toBe(false);
    expect(result.errors.map((e) => e.code)).toEqual(["policy_validation_error"]);
  });

  it("(7c) accepts every scenario policy and reports impossible policies as warnings", () => {
    const result = engine.validate({
      schema,
      policies: {
        "permit-transfer-for-tellers": POLICIES.permitTransferForTellers,
        "permit-small-kzt-transfers": POLICIES.permitSmallKztTransfers,
        "forbid-outside-business-hours": POLICIES.forbidOutsideBusinessHours,
        "permit-support-reads-own-branch": POLICIES.permitSupportReadsOwnBranch,
        "forbid-banking-secrecy": POLICIES.forbidBankingSecrecy,
        "read-a-tool": `permit (principal, action == Action::"readData", resource is Tool);`,
      },
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.warnings.length).toBeGreaterThan(0);
    expect(
      result.warnings.every((w) => w.code === "policy_warning" && w.severity === "warning"),
    ).toBe(true);
  });

  it("(7d) authorize denies a bundle that fails static validation", () => {
    const decision = engine.authorize(
      transferRequest(),
      bundle({
        "permit-all": POLICIES.permitAll,
        "unguarded-amount": `permit (principal, action == Action::"invokeTool", resource)
when { context.arguments.amount <= 1000 };`,
      }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => [e.code, e.policyId])).toEqual([
      ["policy_validation_error", "unguarded-amount"],
    ]);
  });

  it("rejects an invalid policy id at the boundary", () => {
    const result = engine.validate({ schema, policies: { "Bad Id!": POLICIES.permitAll } });
    expect(result.valid).toBe(false);
    expect(result.errors.map((e) => e.code)).toEqual(["invalid_bundle"]);
  });

  it("reports a broken schema", () => {
    const result = engine.validate({
      schema: "entity Agent = { labels: Sett<String> ;",
      policies: {},
    });
    expect(result.valid).toBe(false);
    expect(result.errors.map((e) => e.code)).toEqual(["schema_error"]);
  });
});

// --- Fail-closed invariants -----------------------------------------------------------

describe("fail-closed invariants", () => {
  it("an erroring forbid never lets a permit through (Cedar alone would allow)", () => {
    const decision = engine.authorize(
      transferRequest({ hour: 10 }),
      bundle({
        "permit-all": POLICIES.permitAll,
        "forbid-overflowing": POLICIES.forbidOverflowing,
      }),
    );
    expect(decision).toEqual({
      decision: "deny",
      reasons: [],
      errors: [
        {
          code: "evaluation_error",
          severity: "error",
          message: "policy evaluation failed; the decision fails closed to deny",
          policyId: "forbid-overflowing",
        },
      ],
    });
  });

  it.each([
    ["hour above 23", 25, "too_big"],
    ["negative hour", -1, "too_small"],
    ["fractional hour", 10.5, "invalid_type"],
  ])("denies at the boundary: %s", (_label, hour, issue) => {
    const decision = engine.authorize(
      transferRequest({ hour }),
      bundle({ "permit-all": POLICIES.permitAll }),
    );
    expect(decision).toEqual({
      decision: "deny",
      reasons: [],
      errors: [
        {
          code: "invalid_request",
          severity: "error",
          message: `context.hour: ${issue}`,
          path: "context.hour",
        },
      ],
    });
  });

  it("denies a duplicate entity uid", () => {
    const duplicated: EntityStore = [
      ...entities,
      { uid: paymentsBot, attrs: { labels: ["payments", "admin"] } },
    ];
    const decision = engine.authorize(
      transferRequest(),
      bundle({ "permit-all": POLICIES.permitAll }, { entities: duplicated }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => [e.code, e.path])).toEqual([
      ["duplicate_entity", "entities.6"],
    ]);
  });

  it("denies when the schema does not parse", () => {
    const decision = engine.authorize(
      transferRequest(),
      bundle({ "permit-all": POLICIES.permitAll }, { schema: "entity Agent = {" }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => e.code)).toEqual(["schema_error"]);
  });

  it("rejects an own `__proto__` key instead of silently dropping it (no parser differential)", () => {
    // zod's record() would drop this key: the forbid would vanish and permit-all would allow.
    const policies = Object.fromEntries([
      ["__proto__", "forbid (principal, action, resource);"],
      ["permit-all", POLICIES.permitAll],
    ]);
    const withPolicies = engine.authorize(transferRequest(), bundle(policies));
    expect(withPolicies.decision).toBe("deny");
    expect(withPolicies.errors.map((e) => e.code)).toEqual(["invalid_bundle"]);

    const args = Object.fromEntries<ArgumentValue>([
      ["__proto__", "KZT"],
      ["amount", 1],
    ]);
    const withArguments = engine.authorize(
      transferRequest({ arguments: args }),
      bundle({ "permit-all": POLICIES.permitAll }),
    );
    expect(withArguments.decision).toBe("deny");
    expect(withArguments.errors.map((e) => [e.code, e.path])).toEqual([
      ["invalid_request", "context.arguments"],
    ]);
  });

  describe("judges a plain-data snapshot, never live objects", () => {
    const policies = { "permit-all": POLICIES.permitAll };

    it("ignores inherited properties (a missing field is not satisfied by a prototype)", () => {
      const context = { hour: 10, dataClass: "internal", arguments: {} };
      Object.setPrototypeOf(context, { branch: "almaty" });
      const request = { ...transferRequest() };
      Reflect.set(request, "context", context);
      const decision = engine.authorize(request, bundle(policies));
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => [e.code, e.path])).toEqual([
        ["invalid_request", "context"],
      ]);
    });

    it("never runs getters", () => {
      let reads = 0;
      const request = { ...transferRequest() };
      Object.defineProperty(request, "action", {
        enumerable: true,
        get: () => {
          reads += 1;
          return "invokeTool";
        },
      });
      const decision = engine.authorize(request, bundle(policies));
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => [e.code, e.path])).toEqual([["invalid_request", "action"]]);
      expect(reads).toBe(0);
    });

    it("rejects ill-formed UTF-16 strings at the boundary", () => {
      const decision = engine.authorize(
        { ...transferRequest(), principal: { type: "Agent", id: "bot-\uD800" } },
        bundle(policies),
      );
      expect(decision.errors.map((e) => [e.code, e.path])).toEqual([
        ["invalid_request", "principal.id"],
      ]);
    });
  });

  it("never echoes argument names (caller data) in diagnostics", () => {
    const decision = engine.authorize(
      transferRequest({ arguments: { "acct-4012888888881881": 1 } }),
      bundle({ "permit-all": POLICIES.permitAll }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => e.path)).toEqual(["context.arguments"]);
    expect(JSON.stringify(decision)).not.toContain("4012888888881881");
  });

  it("never echoes request values in diagnostics", () => {
    const cardNumber = 4_012_888_888_881_881;
    const decision = engine.authorize(
      transferRequest({ arguments: { currency: cardNumber } }), // String expected
      bundle({ "permit-all": POLICIES.permitAll }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => e.code)).toEqual(["request_error"]);
    expect(JSON.stringify(decision)).not.toContain(String(cardNumber));
  });
});

// --- Determinism -------------------------------------------------------------------------

describe("determinism", () => {
  it("reports reasons in a stable sorted order, independent of input order", () => {
    const policies = {
      "z-permit": POLICIES.permitAll,
      "a-permit": POLICIES.permitAll,
      "m-permit": POLICIES.permitAll,
    };
    const first = engine.authorize(transferRequest(), bundle(policies));
    const second = engine.authorize(
      transferRequest(),
      bundle(policies, { entities: entities.toReversed() }),
    );
    expect(first).toEqual({
      decision: "allow",
      reasons: ["a-permit", "m-permit", "z-permit"],
      errors: [],
    });
    expect(second).toEqual(first);
  });
});

// --- Engine lifecycle and fault injection --------------------------------------------------

describe("engine", () => {
  it("loads the WASM module once and reports the backend build", async () => {
    expect(loadCedar()).toBe(loadCedar());
    const another = await createPolicyEngine();
    expect(another.info).toEqual(engine.info);
    expect(engine.info).toEqual({
      backend: "cedar",
      backendVersion: "4.15.0",
      languageVersion: "4.7",
    });
  });

  it("denies instead of throwing when the backend throws", async () => {
    const cedar = await loadCedar();
    const port: CedarPort = {
      ...cedar,
      isAuthorized: () => {
        throw new Error("simulated backend failure");
      },
      validate: () => {
        throw new Error("simulated backend failure");
      },
    };
    const faulty = createEngine(port);
    expect(
      faulty.authorize(transferRequest(), bundle({ "permit-all": POLICIES.permitAll })),
    ).toEqual({
      decision: "deny",
      reasons: [],
      errors: [
        {
          code: "engine_error",
          severity: "error",
          message: "authorization engine failure; the decision fails closed to deny",
        },
      ],
    });
    expect(faulty.validate({ schema, policies: {} }).valid).toBe(false);
  });

  it.each([
    ["an allow without any reason", [] as string[]],
    ["an allow citing a policy that is not in the bundle", ["ghost-policy"]],
  ])("denies when the backend returns %s", async (_label, reason) => {
    const cedar = await loadCedar();
    const port: CedarPort = {
      ...cedar,
      isAuthorized: () => ({
        type: "success",
        response: { decision: "allow", diagnostics: { reason, errors: [] } },
        warnings: [],
      }),
    };
    const decision = createEngine(port).authorize(
      transferRequest(),
      bundle({ "forbid-everything": "forbid (principal, action, resource);" }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => e.code)).toEqual(["engine_error"]);
  });

  it("denies when the backend returns an unexpected answer shape", async () => {
    const cedar = await loadCedar();
    const port: CedarPort = {
      ...cedar,
      isAuthorized: (call) => {
        const answer = cedar.isAuthorized(call);
        if (answer.type === "success") {
          Reflect.set(answer.response, "decision", "maybe");
        }
        return answer;
      },
    };
    const decision = createEngine(port).authorize(
      transferRequest(),
      bundle({ "permit-all": POLICIES.permitAll }),
    );
    expect(decision.decision).toBe("deny");
    expect(decision.errors.map((e) => e.code)).toEqual(["engine_error"]);
  });
});
