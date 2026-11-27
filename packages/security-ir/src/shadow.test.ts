import type { CompileProposal, CompilerContext } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { canonicalJson, contentId } from "./canonical";
import { liftToIR, type IRVocabulary } from "./lift";
import { evaluateIR, type IRRequest } from "./semantics";
import {
  type CallVerdict,
  SHADOW_LIMITS,
  type ShadowCall,
  UNKNOWN_TOOL_LABEL,
  UNDECLARED_BRANCH_LABEL,
  type ShadowDiffReport,
  type ShadowReport,
  shadowDiff,
  shadowReplay,
} from "./shadow";
import {
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
} from "./test-support";
import type { SecurityPolicyIR } from "./types";
import { DATA_CLASSES } from "./validate";

// --- Fixtures ----------------------------------------------------------------------------------

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
const permissive = irOf(
  {
    kind: "policies",
    rules: [{ effect: "permit", actions: ["invokeTool"], resource: { anyTool: true } }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

/** One tool with every argument type, allowed for one label: the argument-parsing bench. */
const TYPED_CONTEXT: CompilerContext = {
  tools: [
    {
      id: "typed",
      arguments: {
        s: { type: "string", required: true },
        n: { type: "long" },
        b: { type: "boolean" },
        ss: { type: "set<string>" },
        ns: { type: "set<long>" },
        bs: { type: "set<boolean>" },
      },
    },
    { id: "bare", arguments: {} },
  ],
  agentLabels: ["a"],
  userRoles: [],
};
const typed = irOf(
  {
    kind: "policies",
    rules: [
      {
        effect: "permit",
        principalLabels: ["a"],
        actions: ["invokeTool"],
        resource: { anyTool: true },
      },
    ],
  },
  TYPED_CONTEXT,
);

const DOSSIER = "credit-dossier-read";
const TRANSFER = "transfer-funds";

function ruleId(ir: SecurityPolicyIR, effect: "allow" | "deny", tool?: string): string {
  const rule = ir.rules.find(
    (candidate) =>
      candidate.effect === effect &&
      (tool === undefined
        ? candidate.target.kind === "any_tool"
        : candidate.target.kind === "tool" && candidate.target.tool === tool),
  );
  if (rule === undefined) {
    throw new Error("rule not found");
  }
  return rule.id;
}

/** A legitimate credit officer reading a dossier of their own branch during working hours. */
function legit(overrides: Partial<ShadowCall> = {}): ShadowCall {
  return {
    tool: DOSSIER,
    principal: {
      agentLabels: ["credit_officer"],
      actor: { roles: ["credit_officer"], branch: "almaty" },
    },
    context: { branch: "almaty", hour: 14, dataClass: "pii" },
    arguments: { clientId: "c-001" },
    ...overrides,
  };
}

function replayOf(ir: SecurityPolicyIR, log: unknown, options?: unknown): ShadowReport {
  const result = shadowReplay(ir, log, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function diffOf(
  baseline: SecurityPolicyIR,
  candidate: SecurityPolicyIR,
  log: unknown,
  options?: unknown,
): ShadowDiffReport {
  const result = shadowDiff(baseline, candidate, log, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function verdictOf(ir: SecurityPolicyIR, call: unknown): CallVerdict {
  const entry = replayOf(ir, [call]).results[0];
  if (entry === undefined || entry.verdict === "skipped") {
    throw new Error("skipped");
  }
  if (entry.verdict === "would_allow") {
    return { verdict: "would_allow", rules: entry.rules };
  }
  return entry.reason === "policy"
    ? { verdict: "would_deny", reason: "policy", rules: entry.rules }
    : { verdict: "would_deny", reason: entry.reason };
}

/** Every string value (not key) in a plain-data tree. */
function stringValues(input: unknown): string[] {
  if (typeof input === "string") {
    return [input];
  }
  if (Array.isArray(input)) {
    return input.flatMap((item: unknown) => stringValues(item));
  }
  if (typeof input === "object" && input !== null) {
    return Object.values(input as Record<string, unknown>).flatMap((item) => stringValues(item));
  }
  return [];
}

// --- Replay ------------------------------------------------------------------------------------

describe("shadowReplay on the north star", () => {
  const allowId = ruleId(northStar, "allow", DOSSIER);
  const denyId = ruleId(northStar, "deny");

  it("a legitimate officer would be allowed, with the permit that decided", () => {
    expect(verdictOf(northStar, legit())).toEqual({ verdict: "would_allow", rules: [allowId] });
  });

  it("a support agent, an officer after hours and an officer from another branch would be denied by policy", () => {
    expect(verdictOf(northStar, legit({ principal: { agentLabels: ["support"] } }))).toEqual({
      verdict: "would_deny",
      reason: "policy",
      rules: [],
    });
    expect(
      verdictOf(northStar, legit({ context: { branch: "almaty", hour: 20, dataClass: "pii" } })),
    ).toEqual({
      verdict: "would_deny",
      reason: "policy",
      rules: [],
    });
    expect(
      verdictOf(
        northStar,
        legit({
          principal: {
            agentLabels: ["credit_officer"],
            actor: { roles: ["credit_officer"], branch: "astana" },
          },
        }),
      ),
    ).toEqual({ verdict: "would_deny", reason: "policy", rules: [] });
    // No user at all: the allow needs one.
    expect(verdictOf(northStar, legit({ principal: { agentLabels: ["credit_officer"] } }))).toEqual(
      {
        verdict: "would_deny",
        reason: "policy",
        rules: [],
      },
    );
  });

  it("banking secrecy is denied by the forbid, naming it", () => {
    expect(
      verdictOf(
        northStar,
        legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }),
      ),
    ).toEqual({
      verdict: "would_deny",
      reason: "policy",
      rules: [denyId],
    });
  });

  it("the transfer tool is denied by default, an unknown tool before the policy", () => {
    expect(verdictOf(northStar, legit({ tool: TRANSFER, arguments: {} }))).toEqual({
      verdict: "would_deny",
      reason: "policy",
      rules: [],
    });
    expect(verdictOf(northStar, legit({ tool: "fx-rates", arguments: {} }))).toEqual({
      verdict: "would_deny",
      reason: "unknown_tool",
    });
    expect(verdictOf(northStar, legit({ tool: "Credit-Dossier-Read" }))).toEqual({
      verdict: "would_deny",
      reason: "unknown_tool",
    });
  });

  it("arguments the factory would reject are denied before the policy", () => {
    for (const args of [
      { clientId: 5 },
      {},
      undefined,
      null,
      { clientId: "c-001", extra: true },
      [],
      "c-001",
    ]) {
      expect(verdictOf(northStar, legit({ arguments: args })), JSON.stringify(args)).toEqual({
        verdict: "would_deny",
        reason: "invalid_arguments",
      });
    }
  });

  it("aggregates are exact and results keep log order", () => {
    const log: unknown[] = [
      legit(),
      legit({ principal: { agentLabels: ["support"] } }),
      legit({ tool: "fx-rates", arguments: {} }),
      legit({ arguments: {} }),
      legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }),
      legit({ tool: TRANSFER, arguments: {} }),
      42,
      legit(),
    ];
    const report = replayOf(northStar, log);
    expect(report.version).toBe("shadow-v1");
    expect(report.irId).toBe(contentId("ir", northStar));
    expect(report.total).toBe(8);
    expect(report.counts).toEqual({ allow: 2, deny: 5, skipped: 1 });
    expect(report.denyReasons).toEqual({ policy: 3, unknown_tool: 1, invalid_arguments: 1 });
    expect(report.byTool).toEqual([
      { tool: UNKNOWN_TOOL_LABEL, allow: 0, deny: 1 },
      { tool: DOSSIER, allow: 2, deny: 3 },
      { tool: TRANSFER, allow: 0, deny: 1 },
    ]);
    expect(report.results.map((entry) => entry.index)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect(report.results[0]).toEqual({
      index: 0,
      tool: DOSSIER,
      context: { branch: "almaty", hour: 14, dataClass: "pii" },
      verdict: "would_allow",
      rules: [allowId],
    });
    expect(report.results[6]).toEqual({
      index: 6,
      verdict: "skipped",
      reason: "invalid_record",
      path: "record",
    });
  });

  it("the rates policy opens the rates tool to support agents, with no user and no arguments", () => {
    const call: ShadowCall = {
      tool: "fx-rates",
      principal: { agentLabels: ["support"] },
      context: { branch: "astana", hour: 3, dataClass: "public" },
    };
    expect(verdictOf(rates, call)).toEqual({
      verdict: "would_allow",
      rules: [ruleId(rates, "allow", "fx-rates")],
    });
    expect(verdictOf(rates, { ...call, arguments: { surprise: 1 } })).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
  });

  it("context in the report is the resolver's, never the agent's: the same call differs only by context", () => {
    const report = replayOf(northStar, [
      legit(),
      legit({ context: { branch: "astana", hour: 14, dataClass: "pii" } }),
    ]);
    expect(report.results[0]?.verdict).toBe("would_allow");
    expect(report.results[1]?.verdict).toBe("would_deny");
    expect(report.results[1]).toMatchObject({
      context: { branch: "astana", hour: 14, dataClass: "pii" },
    });
  });
});

// --- Parity with the factory's order and argument acceptance --------------------------------------

describe("shadowReplay: fidelity to the enforcing server", () => {
  const typedCall = (args: unknown): ShadowCall => ({
    tool: "typed",
    principal: { agentLabels: ["a"] },
    context: { branch: "almaty", hour: 12, dataClass: "public" },
    arguments: args,
  });

  it("mirrors the factory's argument acceptance case by case", () => {
    const accepted: unknown[] = [
      { s: "x" },
      { s: "x", n: 1, b: true, ss: ["a", "b"], ns: [1, 2], bs: [true, false] },
      { s: "x".repeat(SHADOW_LIMITS.maxStringLength) },
      { s: "x", ss: Array.from({ length: SHADOW_LIMITS.maxSetSize }, (_, i) => String(i)) },
      { s: "x", n: 1e3 },
      { s: "x", n: -0 },
      { s: "", ss: [], ns: [], bs: [] },
    ];
    for (const args of accepted) {
      expect(verdictOf(typed, typedCall(args)).verdict, JSON.stringify(args).slice(0, 60)).toBe(
        "would_allow",
      );
    }
    const rejected: unknown[] = [
      {}, // required missing
      undefined, // → {} → required missing
      null, // → {} → required missing
      { s: "x", extra: 1 }, // undeclared
      { s: 1 }, // type
      { s: "x", n: 1.5 }, // long must be an integer
      { s: "x", n: "1" },
      { s: "x", n: Number.NaN },
      { s: "x", b: "true" },
      { s: "x", ss: ["a", "a"] }, // duplicate in a set
      { s: "x", ss: ["a", 1] },
      { s: "x", ns: [1, 1.5] },
      { s: "x", bs: [true, "false"] },
      { s: "x".repeat(SHADOW_LIMITS.maxStringLength + 1) },
      { s: "x", ss: Array.from({ length: SHADOW_LIMITS.maxSetSize + 1 }, (_, i) => String(i)) },
      Object.fromEntries(
        Array.from({ length: SHADOW_LIMITS.maxArguments + 1 }, (_, i) => [`k${String(i)}`, 1]),
      ),
      ["x"], // an array is not an argument record
      "x",
      { s: { nested: "x" } },
      { s: "x", n: [1] },
    ];
    for (const args of rejected) {
      expect(
        verdictOf(typed, typedCall(args)),
        args === undefined ? "undefined" : JSON.stringify(args).slice(0, 60),
      ).toEqual({
        verdict: "would_deny",
        reason: "invalid_arguments",
      });
    }
    // A tool without declarations accepts only no arguments at all.
    const bare = { ...typedCall(undefined), tool: "bare" };
    expect(verdictOf(typed, bare).verdict).toBe("would_allow");
    expect(verdictOf(typed, { ...bare, arguments: {} }).verdict).toBe("would_allow");
    expect(verdictOf(typed, { ...bare, arguments: { s: "x" } })).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
    // Arguments that are not plain data (a getter) are rejected like the factory's snapshot rejects them.
    const withGetter = Object.defineProperty({ s: "x" }, "n", { get: () => 1, enumerable: true });
    expect(verdictOf(typed, typedCall(withGetter))).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
  });

  it("unknown tool wins over bad arguments; bad arguments win over the policy", () => {
    expect(verdictOf(northStar, legit({ tool: "nope", arguments: { clientId: 5 } }))).toEqual({
      verdict: "would_deny",
      reason: "unknown_tool",
    });
    // Support would be denied by policy; the broken argument is reported first, as the factory does.
    expect(
      verdictOf(
        northStar,
        legit({ principal: { agentLabels: ["support"] }, arguments: { clientId: 5 } }),
      ),
    ).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
    expect(
      verdictOf(
        northStar,
        legit({ principal: { agentLabels: ["support"] }, arguments: { clientId: "c" } }),
      ),
    ).toEqual({
      verdict: "would_deny",
      reason: "policy",
      rules: [],
    });
  });

  it("decides exactly like evaluateIR on a request matrix", () => {
    const labelSets = [[], ["credit_officer"], ["support"], ["credit_officer", "support"]];
    const actors = [
      undefined,
      { roles: ["credit_officer"], branch: "almaty" },
      { roles: [], branch: "astana" },
    ];
    const hours = [8, 9, 17, 18];
    let checked = 0;
    for (const ir of [northStar, rates, permissive]) {
      for (const tool of [DOSSIER, TRANSFER, "fx-rates"]) {
        for (const agentLabels of labelSets) {
          for (const actor of actors) {
            for (const hour of hours) {
              for (const dataClass of DATA_CLASSES) {
                const call: ShadowCall = {
                  tool,
                  principal: { agentLabels, ...(actor === undefined ? {} : { actor }) },
                  context: { branch: "almaty", hour, dataClass },
                  arguments: tool === DOSSIER ? { clientId: "c-001" } : {},
                };
                const verdict = verdictOf(ir, call);
                const declared = ir.resources.some((r) => r.kind === "tool" && r.id === tool);
                if (!declared) {
                  expect(verdict).toEqual({ verdict: "would_deny", reason: "unknown_tool" });
                  continue;
                }
                const request: IRRequest = {
                  agentLabels,
                  ...(actor === undefined ? {} : { actor }),
                  action: "invoke",
                  target: { kind: "tool", tool },
                  facts: { targetBranch: "almaty", targetDataClass: dataClass, hour },
                  arguments: tool === DOSSIER ? { clientId: "c-001" } : {},
                };
                const expected = evaluateIR(ir, request);
                expect(verdict).toEqual(
                  expected.decision === "allow"
                    ? { verdict: "would_allow", rules: expected.rules }
                    : { verdict: "would_deny", reason: "policy", rules: expected.rules },
                );
                checked += 1;
              }
            }
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(1_000);
  });

  it("an explicit undefined and a missing arguments key are the same as the factory's `?? {}`", () => {
    const bare: ShadowCall = {
      tool: "bare",
      principal: { agentLabels: ["a"] },
      context: { branch: "x", hour: 1, dataClass: "public" },
    };
    expect(verdictOf(typed, bare).verdict).toBe("would_allow");
    expect(verdictOf(typed, { ...bare, arguments: undefined }).verdict).toBe("would_allow");
    expect(verdictOf(typed, { ...bare, arguments: null }).verdict).toBe("would_allow");
  });

  it("judges the tool name like requestedName: non-string, empty, garbled or undeclared is unknown_tool, never skipped", () => {
    const names: unknown[] = [
      5,
      "",
      "x".repeat(300),
      "credit\u202e-dossier-read",
      "a\u0000",
      null,
      { id: DOSSIER },
      "fx-rates",
    ];
    for (const tool of names) {
      const report = replayOf(northStar, [{ ...legit(), tool }]);
      expect(report.results[0], JSON.stringify(tool)).toMatchObject({
        tool: UNKNOWN_TOOL_LABEL,
        verdict: "would_deny",
        reason: "unknown_tool",
      });
    }
    const withoutTool: unknown = Object.fromEntries(
      Object.entries(legit()).filter(([key]) => key !== "tool"),
    );
    expect(replayOf(northStar, [withoutTool]).results[0]).toMatchObject({
      tool: UNKNOWN_TOOL_LABEL,
      verdict: "would_deny",
      reason: "unknown_tool",
    });
    // Resolver text is accepted at the factory's bounds, not shadow's own: 1000 labels of 4096 characters.
    const wide = legit({
      principal: {
        agentLabels: Array.from({ length: SHADOW_LIMITS.maxSetSize }, (_, i) => `l${String(i)}`),
        actor: { roles: ["credit_officer"], branch: "x".repeat(SHADOW_LIMITS.maxStringLength) },
      },
      context: { branch: "x".repeat(SHADOW_LIMITS.maxStringLength), hour: 14, dataClass: "pii" },
    });
    expect(replayOf(northStar, [wide]).results[0]).toMatchObject({
      verdict: "would_deny",
      reason: "policy",
      context: { branch: UNDECLARED_BRANCH_LABEL },
    });
    expect(
      replayOf(northStar, [
        {
          ...legit(),
          principal: {
            agentLabels: Array.from({ length: SHADOW_LIMITS.maxSetSize + 1 }, () => "l"),
          },
        },
      ]).results[0]?.verdict,
    ).toBe("skipped");
  });

  it("rejects arguments that are not plain data exactly where the factory's snapshot does", () => {
    const protoKey = Object.defineProperty({ s: "x" }, "__proto__", {
      value: {},
      enumerable: true,
      configurable: true,
      writable: true,
    });
    const symbolKey = { s: "x", [Symbol("k")]: 1 };
    const hidden = Object.defineProperty({ s: "x" }, "n", { value: 1, enumerable: false });
    // A transparent Proxy is indistinguishable from plain data for both snapshots; a trapping one is not.
    const proxied = new Proxy(
      { s: "x" },
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    for (const args of [
      protoKey,
      symbolKey,
      hidden,
      proxied,
      { s: "\ud800" },
      { s: "x", ns: [0, -0] },
    ]) {
      expect(verdictOf(typed, typedCall(args))).toEqual({
        verdict: "would_deny",
        reason: "invalid_arguments",
      });
    }
    // Boundaries hold for set elements and for the long set too.
    expect(
      verdictOf(typed, typedCall({ s: "x", ss: ["y".repeat(SHADOW_LIMITS.maxStringLength)] }))
        .verdict,
    ).toBe("would_allow");
    expect(
      verdictOf(typed, typedCall({ s: "x", ss: ["y".repeat(SHADOW_LIMITS.maxStringLength + 1)] })),
    ).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
    expect(
      verdictOf(
        typed,
        typedCall({ s: "x", ns: Array.from({ length: SHADOW_LIMITS.maxSetSize }, (_, i) => i) }),
      ).verdict,
    ).toBe("would_allow");
    expect(
      verdictOf(
        typed,
        typedCall({
          s: "x",
          ns: Array.from({ length: SHADOW_LIMITS.maxSetSize + 1 }, (_, i) => i),
        }),
      ),
    ).toEqual({
      verdict: "would_deny",
      reason: "invalid_arguments",
    });
  });

  it("own-branch standing is read from the resolver's actor and target branches, both ways", () => {
    for (const targetBranch of ["almaty", "astana"]) {
      for (const actorBranch of ["almaty", "astana"]) {
        const call = legit({
          principal: {
            agentLabels: ["credit_officer"],
            actor: { roles: ["credit_officer"], branch: actorBranch },
          },
          context: { branch: targetBranch, hour: 14, dataClass: "pii" },
        });
        const expected = evaluateIR(northStar, {
          agentLabels: ["credit_officer"],
          actor: { roles: ["credit_officer"], branch: actorBranch },
          action: "invoke",
          target: { kind: "tool", tool: DOSSIER },
          facts: { targetBranch, targetDataClass: "pii", hour: 14 },
          arguments: { clientId: "c-001" },
        });
        expect(verdictOf(northStar, call).verdict).toBe(
          expected.decision === "allow" ? "would_allow" : "would_deny",
        );
        expect(expected.decision).toBe(targetBranch === actorBranch ? "allow" : "deny");
      }
    }
  });
});

// --- Diff --------------------------------------------------------------------------------------

describe("shadowDiff: deployment impact", () => {
  const log: ShadowCall[] = [
    legit(), // 0 allowed by both
    legit({ tool: TRANSFER, arguments: {} }), // 1 permissive allows, north star denies
    legit({ principal: { agentLabels: ["support"] } }), // 2 permissive allows, north star denies
    legit({ tool: "fx-rates", arguments: {} }), // 3 unknown in both
    legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }), // 4 permissive allows (no forbid), north star denies
    legit({ arguments: { clientId: 7 } }), // 5 invalid in both
  ];

  it("permissive → north star: what the deployment breaks", () => {
    const report = diffOf(permissive, northStar, log);
    expect(report.version).toBe("shadow-diff-v1");
    expect(report.baselineIrId).toBe(contentId("ir", permissive));
    expect(report.candidateIrId).toBe(contentId("ir", northStar));
    expect(report.total).toBe(6);
    expect(report.counts).toEqual({
      unchanged_allow: 1,
      unchanged_deny: 2,
      newly_denied: 3,
      newly_allowed: 0,
      skipped: 0,
    });
    expect(report.newlyDenied).toEqual([1, 2, 4]);
    expect(report.newlyAllowed).toEqual([]);
    expect(report.results.map((entry) => entry.change)).toEqual([
      "unchanged_allow",
      "newly_denied",
      "newly_denied",
      "unchanged_deny",
      "newly_denied",
      "unchanged_deny",
    ]);
    expect(report.results[1]).toEqual({
      index: 1,
      tool: TRANSFER,
      context: { branch: "almaty", hour: 14, dataClass: "pii" },
      change: "newly_denied",
      base: { verdict: "would_allow", rules: [ruleId(permissive, "allow")] },
      candidate: { verdict: "would_deny", reason: "policy", rules: [] },
    });
    expect(report.results[4]).toMatchObject({
      candidate: { verdict: "would_deny", reason: "policy", rules: [ruleId(northStar, "deny")] },
    });
    expect(report.byTool).toEqual([
      { tool: UNKNOWN_TOOL_LABEL, newlyDenied: 0, newlyAllowed: 0 },
      { tool: DOSSIER, newlyDenied: 2, newlyAllowed: 0 },
      { tool: TRANSFER, newlyDenied: 1, newlyAllowed: 0 },
    ]);
  });

  it("north star → permissive: the loosening shows as newly allowed", () => {
    const report = diffOf(northStar, permissive, log);
    expect(report.counts).toEqual({
      unchanged_allow: 1,
      unchanged_deny: 2,
      newly_denied: 0,
      newly_allowed: 3,
      skipped: 0,
    });
    expect(report.newlyAllowed).toEqual([1, 2, 4]);
  });

  it("a tool the candidate declares turns an unknown-tool deny into an allow", () => {
    const call: ShadowCall = {
      tool: "fx-rates",
      principal: { agentLabels: ["support"] },
      context: { branch: "astana", hour: 3, dataClass: "public" },
    };
    const report = diffOf(northStar, rates, [call]);
    expect(report.results[0]).toMatchObject({
      change: "newly_allowed",
      base: { verdict: "would_deny", reason: "unknown_tool" },
      candidate: { verdict: "would_allow" },
    });
  });

  it("a policy diffed against itself changes nothing", () => {
    const report = diffOf(northStar, northStar, log);
    expect(report.counts.newly_denied + report.counts.newly_allowed).toBe(0);
    expect(report.counts.unchanged_allow + report.counts.unchanged_deny).toBe(6);
    expect(report.baselineIrId).toBe(report.candidateIrId);
  });

  it("skipped records are skipped under both policies and never classified", () => {
    const report = diffOf(permissive, northStar, [legit(), { tool: DOSSIER }, "x"]);
    expect(report.counts.skipped).toBe(2);
    expect(report.results[1]).toEqual({
      index: 1,
      change: "skipped",
      reason: "invalid_record",
      path: "record.principal",
    });
    expect(report.results[2]).toEqual({
      index: 2,
      change: "skipped",
      reason: "invalid_record",
      path: "record",
    });
  });

  it("agrees with two replays", () => {
    const before = replayOf(permissive, log);
    const after = replayOf(northStar, log);
    const report = diffOf(permissive, northStar, log);
    report.results.forEach((entry, index) => {
      if (entry.change === "skipped") {
        return;
      }
      const b = before.results[index];
      const a = after.results[index];
      expect(b).toMatchObject(entry.base);
      expect(a).toMatchObject(entry.candidate);
    });
  });

  it("a candidate that redeclares an argument type turns accepted arguments into invalid ones", () => {
    const retyped = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["a"],
            actions: ["invokeTool"],
            resource: { anyTool: true },
          },
        ],
      },
      {
        ...TYPED_CONTEXT,
        tools: [
          { id: "typed", arguments: { s: { type: "long", required: true } } },
          { id: "bare", arguments: {} },
        ],
      },
    );
    const call: ShadowCall = {
      tool: "typed",
      principal: { agentLabels: ["a"] },
      context: { branch: "x", hour: 1, dataClass: "public" },
      arguments: { s: "x" },
    };
    expect(diffOf(typed, retyped, [call]).results[0]).toMatchObject({
      change: "newly_denied",
      base: { verdict: "would_allow" },
      candidate: { verdict: "would_deny", reason: "invalid_arguments" },
    });
    expect(diffOf(retyped, typed, [call]).results[0]).toMatchObject({ change: "newly_allowed" });
  });
});

// --- Boundaries --------------------------------------------------------------------------------

describe("shadow: fail-closed boundaries", () => {
  it("an empty log is a report of zeros, not an error", () => {
    const report = replayOf(northStar, []);
    expect(report.total).toBe(0);
    expect(report.counts).toEqual({ allow: 0, deny: 0, skipped: 0 });
    expect(report.byTool).toEqual([]);
    expect(diffOf(northStar, permissive, []).counts).toEqual({
      unchanged_allow: 0,
      unchanged_deny: 0,
      newly_denied: 0,
      newly_allowed: 0,
      skipped: 0,
    });
  });

  it("refuses an invalid IR, log or options with value-free paths", () => {
    expect(shadowReplay(undefined, [])).toEqual({ ok: false, code: "invalid_ir", path: "ir" });
    expect(shadowReplay({ ...northStar, version: "ir-v2" }, [])).toEqual({
      ok: false,
      code: "invalid_ir",
      path: "ir.version",
    });
    expect(shadowDiff({ ...northStar, version: "ir-v2" }, northStar, [])).toEqual({
      ok: false,
      code: "invalid_ir",
      path: "baseline.version",
    });
    expect(shadowDiff(northStar, null, [])).toEqual({
      ok: false,
      code: "invalid_ir",
      path: "candidate",
    });
    for (const log of [
      undefined,
      null,
      {},
      "log",
      new Array<unknown>(SHADOW_LIMITS.maxRecords + 1).fill(legit()),
    ]) {
      expect(shadowReplay(northStar, log)).toEqual({ ok: false, code: "invalid_log", path: "log" });
    }
    expect(shadowReplay(northStar, [legit(), legit()], { maxRecords: 1 })).toEqual({
      ok: false,
      code: "invalid_log",
      path: "log",
    });
    for (const [options, path] of [
      [{ maxRecords: 0 }, "options.maxRecords"],
      [{ maxRecords: 1.5 }, "options.maxRecords"],
      [{ extra: 1 }, "options.[key]"],
      [null, "options"],
    ] as const) {
      expect(shadowReplay(northStar, [], options)).toEqual({
        ok: false,
        code: "invalid_options",
        path,
      });
    }
    // A hostile log (a Proxy) is refused or skipped, never thrown.
    const hostile = new Proxy([], {
      get(target, property) {
        if (property === "length") {
          return 1;
        }
        if (property === "0") {
          throw new Error("trap");
        }
        return Reflect.get(target, property) as unknown;
      },
    });
    const result = shadowReplay(northStar, hostile);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.report.results[0]).toEqual({
        index: 0,
        verdict: "skipped",
        reason: "invalid_record",
        path: "record",
      });
    }
  });

  it("skips malformed records one by one and replays their neighbours", () => {
    const records: unknown[] = [
      legit(),
      null,
      { ...legit(), context: { branch: "almaty", hour: 24, dataClass: "pii" } },
      { ...legit(), context: { branch: "almaty", hour: 14, dataClass: "secret" } },
      { ...legit(), context: 5 },
      {
        ...legit(),
        principal: { agentLabels: ["credit_officer"], actor: { roles: [], branch: "" } },
      },
      { ...legit(), unexpected: 1 },
      new Proxy(
        {},
        {
          ownKeys: () => {
            throw new Error("trap");
          },
        },
      ),
      [legit()],
      legit(),
    ];
    const report = replayOf(northStar, records);
    expect(report.counts).toEqual({ allow: 2, deny: 0, skipped: 8 });
    const paths = report.results.map((entry) => (entry.verdict === "skipped" ? entry.path : "-"));
    expect(paths).toEqual([
      "-",
      "record",
      "record.context.hour",
      "record.context.dataClass",
      "record.context",
      "record.principal.actor.branch",
      "record.[key]",
      "record",
      "record",
      "-",
    ]);
  });

  it("is deterministic, frozen and plain", () => {
    const log = [legit(), legit({ tool: TRANSFER, arguments: {} }), 1, legit({ arguments: {} })];
    const first = replayOf(northStar, log);
    const firstDiff = diffOf(permissive, northStar, log);
    for (let round = 0; round < 10; round += 1) {
      expect(canonicalJson(replayOf(northStar, log))).toBe(canonicalJson(first));
      expect(canonicalJson(diffOf(permissive, northStar, log))).toBe(canonicalJson(firstDiff));
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.results)).toBe(true);
    expect(Object.isFrozen(first.results[0])).toBe(true);
    expect(Object.isFrozen(firstDiff.results[1])).toBe(true);
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
    expect(JSON.parse(JSON.stringify(firstDiff))).toEqual(firstDiff);
  });

  it("carries no argument value, argument name or principal detail: safe to sign and show", () => {
    const secrets = [
      "SECRET-4711",
      "leak_SECRETNAME",
      "USERHOME-9",
      "LABEL-ZZZ",
      "ROLE-QQQ",
      "TOOL-SECRET",
      "BRANCH-SECRET",
    ];
    const log: unknown[] = [
      legit({ arguments: { clientId: "SECRET-4711" } }),
      legit({ arguments: { clientId: "c", leak_SECRETNAME: 1 } }),
      legit({ tool: TRANSFER, arguments: { recipients: ["SECRET-4711"], amount: 10 } }),
      legit({ tool: "TOOL-SECRET", arguments: {} }),
      legit({ tool: 5 as unknown as string, arguments: {} }),
      legit({ context: { branch: "BRANCH-SECRET", hour: 14, dataClass: "pii" } }),
      legit({
        principal: {
          agentLabels: ["LABEL-ZZZ"],
          actor: { roles: ["ROLE-QQQ"], branch: "USERHOME-9" },
        },
      }),
      { ...legit(), arguments: { clientId: "SECRET-4711" }, extra: "SECRET-4711" },
      legit({
        context: { branch: "almaty", hour: 14, dataClass: "pii" },
        arguments: new Proxy(
          {},
          {
            ownKeys: () => ["SECRET-4711"],
            getOwnPropertyDescriptor: () => ({
              value: "SECRET-4711",
              enumerable: true,
              configurable: true,
            }),
          },
        ),
      }),
    ];
    for (const text of [
      canonicalJson(replayOf(northStar, log)),
      canonicalJson(diffOf(permissive, northStar, log)),
    ]) {
      for (const secret of secrets) {
        expect(text.includes(secret), secret).toBe(false);
      }
    }
    // Only schema words, tool ids, context values, rule addresses and codes are string values.
    const values = new Set(stringValues(replayOf(northStar, log)));
    for (const value of values) {
      expect(
        /^(shadow-v1|ir-[0-9a-f]{32}|would_allow|would_deny|skipped|policy|unknown_tool|invalid_arguments|invalid_record|record(\.[A-Za-z.[\]]+)?|credit-dossier-read|transfer-funds|almaty|pii|\[unknown\]|\[undeclared\])$/.test(
          value,
        ),
        value,
      ).toBe(true);
    }
  });
  it("a sparse log skips its holes; a log that traps is not a log", () => {
    const sparse: unknown[] = [legit(), legit()];
    sparse.length = 3;
    const report = replayOf(northStar, sparse);
    expect(report.counts).toEqual({ allow: 2, deny: 0, skipped: 1 });
    expect(report.results[2]).toEqual({
      index: 2,
      verdict: "skipped",
      reason: "invalid_record",
      path: "record",
    });
    const trapping = new Proxy([], {
      get(target, property) {
        if (property === "length") {
          throw new Error("trap");
        }
        return Reflect.get(target, property) as unknown;
      },
    });
    expect(shadowReplay(northStar, trapping)).toEqual({
      ok: false,
      code: "invalid_log",
      path: "log",
    });
    expect(shadowDiff(northStar, permissive, trapping)).toEqual({
      ok: false,
      code: "invalid_log",
      path: "log",
    });
  });
});
