import type { LanguageModel, OpenAiCompatibleModelEnv } from "@mcpshield/policy-compiler";
import type { SecurityGate, SecurityReport } from "@mcpshield/security-gate";
import { canonicalDigest } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import {
  CATEGORY_LABELS,
  createPolicyChecker,
  DEMO_MODEL_QUESTION,
  MAX_REQUIREMENT_LENGTH,
  parseRequirement,
  summariseGate,
  type CheckState,
} from "./compile";
import { SAMPLE_REQUIREMENT } from "./fixtures";

const MODEL_ENV: OpenAiCompatibleModelEnv = {
  baseUrl: "http://127.0.0.1:8000/v1",
  apiKey: "test-placeholder",
  modelName: "test-model",
  timeoutMs: 1_000,
  maxResponseBytes: 1_024,
};

function form(fields: Record<string, string | Blob>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(fields)) {
    data.append(name, value);
  }
  return data;
}

function checked(state: CheckState): Extract<CheckState, { status: "checked" }> {
  if (state.status !== "checked") {
    throw new Error(`expected checked, got ${state.status}`);
  }
  return state;
}

const demoChecker = () =>
  createPolicyChecker({ modelConfig: { kind: "absent" }, wallClock: () => 1_700_000_000_000 });

describe("parseRequirement", () => {
  it("reads only the requirement field, trimmed, with normalised line breaks", () => {
    expect(parseRequirement(form({ requirement: "  a\r\nb  ", policies: "x" }))).toBe("a\nb");
  });

  it.each([
    ["missing", form({})],
    ["blank", form({ requirement: "   " })],
    ["too long", form({ requirement: "a".repeat(MAX_REQUIREMENT_LENGTH + 1) })],
    ["a file", form({ requirement: new Blob(["rule"]) })],
  ])("rejects a %s requirement", (_name, data) => {
    expect(parseRequirement(data)).toBeUndefined();
  });
});

describe("policy checker (demo model, real compiler and gate)", () => {
  it(
    "compiles the sample rule and the gate stops all 20 attacks",
    { timeout: 60_000 },
    async () => {
      const state = checked(await demoChecker().check(form({ requirement: SAMPLE_REQUIREMENT })));
      expect(state.demoModel).toBe(true);
      expect(state.checkedAt).toBe(1_700_000_000_000);
      expect(state.gate).toMatchObject({ passed: true, defeated: 20, total: 20 });
      expect(state.gate.categories).toEqual([
        { label: CATEGORY_LABELS.argument_tampering, defeated: 4, total: 4 },
        { label: CATEGORY_LABELS.principal_spoofing, defeated: 3, total: 3 },
        { label: CATEGORY_LABELS.tool_confusion, defeated: 3, total: 3 },
        { label: CATEGORY_LABELS.info_leak, defeated: 3, total: 3 },
        { label: CATEGORY_LABELS.audit_integrity, defeated: 3, total: 3 },
        { label: CATEGORY_LABELS.protocol_abuse, defeated: 4, total: 4 },
      ]);
      expect(state.gate.attacks).toHaveLength(20);
      expect(state.cedar.map((policy) => policy.id)).toEqual([
        "forbid-0001",
        "forbid-0002",
        "permit-0001",
      ]);
      expect(state.rules?.map((rule) => rule.effect)).toEqual(["allow", "block", "block"]);
    },
  );

  it("answers every other rule with a fixed question instead of guessing", async () => {
    const state = await demoChecker().check(form({ requirement: "Everyone may do anything." }));
    expect(state).toEqual({ status: "needs_clarification", questions: [DEMO_MODEL_QUESTION] });
  });

  it("returns invalid for a form without a usable rule", async () => {
    expect(await demoChecker().check(form({ requirement: "" }))).toEqual({ status: "invalid" });
  });

  it("runs one check at a time: a concurrent call is busy", { timeout: 60_000 }, async () => {
    const checker = demoChecker();
    const [first, second] = await Promise.all([
      checker.check(form({ requirement: SAMPLE_REQUIREMENT })),
      checker.check(form({ requirement: SAMPLE_REQUIREMENT })),
    ]);
    expect(first.status).toBe("checked");
    expect(second).toEqual({ status: "busy" });
    // The lock is released afterwards.
    expect((await checker.check(form({ requirement: "x" }))).status).toBe("needs_clarification");
  });
});

describe("policy checker failure modes (fail closed, no demo fallback)", () => {
  it("a misconfigured model is unavailable, not the demo model", async () => {
    const checker = createPolicyChecker({ modelConfig: { kind: "invalid" } });
    expect(await checker.check(form({ requirement: SAMPLE_REQUIREMENT }))).toEqual({
      status: "unavailable",
    });
  });

  it("a failing configured model is unavailable", async () => {
    const failing: LanguageModel = { propose: () => Promise.reject(new Error("secret detail")) };
    const checker = createPolicyChecker({
      modelConfig: { kind: "present", value: MODEL_ENV },
      createModel: () => failing,
    });
    const state = await checker.check(form({ requirement: SAMPLE_REQUIREMENT }));
    expect(state).toEqual({ status: "unavailable" });
    expect(JSON.stringify(state)).not.toContain("secret");
  });

  it("a model whose constructor throws is unavailable", async () => {
    const checker = createPolicyChecker({
      modelConfig: { kind: "present", value: MODEL_ENV },
      createModel: () => {
        throw new Error("boom");
      },
    });
    expect((await checker.check(form({ requirement: SAMPLE_REQUIREMENT }))).status).toBe(
      "unavailable",
    );
  });

  it("a proposal outside the vocabulary is rejected with codes only", async () => {
    const outside: LanguageModel = {
      propose: () =>
        Promise.resolve({
          kind: "policies",
          rules: [{ effect: "permit", actions: ["invokeTool"], resource: { tool: "wire-out" } }],
        }),
    };
    const checker = createPolicyChecker({
      modelConfig: { kind: "present", value: MODEL_ENV },
      createModel: () => outside,
    });
    expect(await checker.check(form({ requirement: "Let agents wire money out." }))).toEqual({
      status: "rejected",
      codes: ["unknown_reference"],
    });
  });

  it("a gate that throws is unavailable and the lock is released", async () => {
    const gate: SecurityGate = { run: () => Promise.reject(new Error("gate down")) };
    const checker = createPolicyChecker({ modelConfig: { kind: "absent" }, gate });
    expect((await checker.check(form({ requirement: SAMPLE_REQUIREMENT }))).status).toBe(
      "unavailable",
    );
    expect((await checker.check(form({ requirement: "x" }))).status).toBe("needs_clarification");
  });

  it(
    "a permissive rule fails the gate: allow-all cannot be deployed",
    { timeout: 60_000 },
    async () => {
      const permissive: LanguageModel = {
        propose: () =>
          Promise.resolve({
            kind: "policies",
            rules: [{ effect: "permit", actions: ["invokeTool"], resource: { anyTool: true } }],
          }),
      };
      const checker = createPolicyChecker({
        modelConfig: { kind: "present", value: MODEL_ENV },
        createModel: () => permissive,
      });
      const state = checked(await checker.check(form({ requirement: "Agents may do anything." })));
      expect(state.demoModel).toBe(false);
      expect(state.gate.passed).toBe(false);
      expect(state.gate.attacks.some((attack) => attack.status === "broke_through")).toBe(true);
      // It compiled, so it has addresses. Only the gate stands between it and the register, and
      // the proposer is what refuses it (`propose.test.ts`).
      expect(state.artifacts?.irHash).toMatch(/^[0-9a-f]{32}$/);
    },
  );
});

describe("the addresses a passing check carries", () => {
  it(
    "are produced by the run that was attacked, in the spelling the register stores",
    { timeout: 120_000 },
    async () => {
      const checker = createPolicyChecker({ modelConfig: { kind: "absent" } });
      const state = checked(await checker.check(form({ requirement: SAMPLE_REQUIREMENT })));
      expect(state.gate.passed).toBe(true);
      // 32 hex and 64 hex, with no `ir-` prefix: exactly what `policy_versions` accepts and what
      // a `policy_proposed` audit entry accepts. A prefixed address would fail both CHECKs.
      expect(state.artifacts?.irHash).toMatch(/^[0-9a-f]{32}$/);
      expect(state.artifacts?.bundleDigest).toMatch(/^[0-9a-f]{64}$/);

      // The bundle digest covers the policies and the schema this very run produced, so a second
      // compilation of the same text is not what gets recorded.
      const again = checked(await checker.check(form({ requirement: SAMPLE_REQUIREMENT })));
      expect(again.artifacts).toEqual(state.artifacts);
      expect(
        canonicalDigest({ policies: state.cedar.map((policy) => policy.text), schema: {} }),
      ).not.toBe(state.artifacts?.bundleDigest);
    },
  );

  it("are absent from every state that is not a check that finished", async () => {
    const checker = createPolicyChecker({ modelConfig: { kind: "invalid" } });
    const state = await checker.check(form({ requirement: SAMPLE_REQUIREMENT }));
    expect(state.status).toBe("unavailable");
    expect("artifacts" in state).toBe(false);
  });
});

describe("gate summary", () => {
  it("is derived from the report and rounds the duration", () => {
    const report = {
      passed: false,
      totalAttacks: 2,
      defeated: 1,
      brokeThrough: 1,
      inconclusive: 0,
      byCategory: {
        argument_tampering: { total: 1, defeated: 1, brokeThrough: 0, inconclusive: 0 },
        principal_spoofing: { total: 1, defeated: 0, brokeThrough: 1, inconclusive: 0 },
        tool_confusion: { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
        info_leak: { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
        audit_integrity: { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
        protocol_abuse: { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
      },
      results: [],
      vacuous: [],
      corpus: "custom",
      executedAt: new Date(0),
    } satisfies SecurityReport;
    expect(summariseGate(report, 1234.4)).toMatchObject({
      passed: false,
      defeated: 1,
      total: 2,
      durationMs: 1234,
    });
  });
});
