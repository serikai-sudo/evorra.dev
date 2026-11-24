import { describe, expect, it } from "vitest";

import { type CedarPort, loadCedar } from "./cedar-adapter";
import { createEngine, createPolicyEngine } from "./engine";
import { LIMITS, measureSource } from "./input";
import { buildAuthzSchemaV1 } from "./schema-v1";
import type { AuthorizationBundle, AuthzRequest, PolicySet } from "./types";

const schema = buildAuthzSchemaV1({ amount: { type: "long" } });

const request: AuthzRequest = {
  principal: { type: "Agent", id: "payments-bot" },
  action: "invokeTool",
  resource: { type: "Tool", id: "transfer-funds" },
  context: { branch: "almaty", hour: 10, dataClass: "internal", arguments: {} },
};

function bundle(policies: PolicySet): AuthorizationBundle {
  return {
    policies,
    schema,
    entities: [
      { uid: { type: "Agent", id: "payments-bot" }, attrs: { labels: ["payments"] } },
      {
        uid: { type: "Tool", id: "transfer-funds" },
        attrs: { server: "core", sensitivity: "high" },
      },
    ],
  };
}

const permitAll = "permit (principal, action, resource);";
const permitWhen = (condition: string): string =>
  `permit (principal, action, resource) when { ${condition} };`;

// Shapes that trap the pinned Cedar WASM build (measured: 121 parentheses, 308 `+` links).
const TRAPPING = {
  parentheses: permitWhen(`${"(".repeat(200)}true${")".repeat(200)}`),
  plusChain: permitWhen(`1${" + 1".repeat(310)} > 0`),
  attributeChain: permitWhen(`context${".a".repeat(310)} == 1`),
};

const engine = await createPolicyEngine();

describe("complexity limits keep Cedar out of its stack-overflow range", () => {
  it.each(Object.entries(TRAPPING))(
    "rejects %s before it reaches the backend, and the engine stays healthy",
    (_shape, policy) => {
      const decision = engine.authorize(request, bundle({ deep: policy, "permit-all": permitAll }));
      expect(decision.decision).toBe("deny");
      expect(decision.errors.map((e) => [e.code, e.policyId])).toEqual([
        ["policy_too_complex", "deep"],
      ]);
      expect(engine.validate({ schema, policies: { deep: policy } }).errors[0]?.code).toBe(
        "policy_too_complex",
      );
      // The shared WASM instance was never touched by the deep policy.
      expect(engine.authorize(request, bundle({ "permit-all": permitAll })).decision).toBe("allow");
    },
  );

  it("evaluates the worst case the limits admit (depth 16 holding 128 chained links)", () => {
    const depth = LIMITS.maxNestingDepth;
    const links = LIMITS.maxChainOperators;
    // `when { ... }` is one level already.
    const parens = depth - 1;
    const worstCase = permitWhen(
      `${"(".repeat(parens)}1${" + 1".repeat(links)}${")".repeat(parens)} > 0`,
    );
    expect(measureSource(worstCase, "policy")).toEqual({
      nestingDepth: depth,
      chainOperators: links,
    });
    expect(engine.authorize(request, bundle({ "worst-case": worstCase }))).toEqual({
      decision: "allow",
      reasons: ["worst-case"],
      errors: [],
    });
  });

  it("does not count brackets or operators inside strings and comments", () => {
    const source = `// ((((((((((((((((((((((( + + + . . .
permit (principal, action, resource) when { context.branch == "((((((((((((((((((((( \\" ...." };`;
    expect(measureSource(source, "policy")).toEqual({ nestingDepth: 1, chainOperators: 1 });
  });

  it("counts `if` as a keyword only, not inside identifiers", () => {
    expect(measureSource('if ifx then "if" else ifelse', "policy").chainOperators).toBe(1);
  });

  it("does not limit long `&&` chains (Cedar handles them without recursion)", () => {
    const conjunction = permitWhen(`true${" && true".repeat(1_000)}`);
    expect(engine.authorize(request, bundle({ conjunction })).decision).toBe("allow");
  });

  it("rejects a schema nested deeper than the limit", () => {
    const deepType = `${"Set<".repeat(20)}String${">".repeat(20)}`;
    const deepSchema = schema.replace('"labels": Set<String>', `"labels": ${deepType}`);
    const result = engine.validate({ schema: deepSchema, policies: {} });
    expect(result.valid).toBe(false);
    expect(result.errors.map((e) => e.code)).toEqual(["schema_error"]);
  });
});

describe("a trapped backend is never trusted again", () => {
  function trappingPort(
    cedar: CedarPort,
    makeError: () => Error,
  ): { port: CedarPort; calls: () => number } {
    let calls = 0;
    const port: CedarPort = {
      ...cedar,
      isAuthorized: () => {
        calls += 1;
        throw makeError();
      },
    };
    return { port, calls: () => calls };
  }

  it.each([
    [
      "WebAssembly.RuntimeError",
      () => {
        const trap = new Error("unreachable");
        trap.name = "RuntimeError";
        return trap;
      },
    ],
    ["RangeError (stack exhaustion)", () => new RangeError("Maximum call stack size exceeded")],
  ])("poisons the backend on %s", async (_label, makeError) => {
    const { port, calls } = trappingPort(await loadCedar(), makeError);
    const trapped = createEngine(port);

    const first = trapped.authorize(request, bundle({ "permit-all": permitAll }));
    expect(first.decision).toBe("deny");
    expect(first.errors[0]?.message).toContain("restart required");

    // Every later call denies without touching the backend; no new engine can be built over it.
    const second = trapped.authorize(request, bundle({ "permit-all": permitAll }));
    expect(second.decision).toBe("deny");
    expect(trapped.validate({ schema, policies: {} }).valid).toBe(false);
    expect(calls()).toBe(1);
    expect(() => createEngine(port)).toThrow(/restart required/);
  });

  it("does not poison the backend on an ordinary binding error", async () => {
    const cedar = await loadCedar();
    let failNext = true;
    const port: CedarPort = {
      ...cedar,
      isAuthorized: (call) => {
        if (failNext) {
          failNext = false;
          throw new Error("Failed to deserialize JsValue");
        }
        return cedar.isAuthorized(call);
      },
    };
    const flaky = createEngine(port);
    expect(flaky.authorize(request, bundle({ "permit-all": permitAll })).errors[0]?.message).toBe(
      "authorization engine failure; the decision fails closed to deny",
    );
    expect(flaky.authorize(request, bundle({ "permit-all": permitAll })).decision).toBe("allow");
  });
});
