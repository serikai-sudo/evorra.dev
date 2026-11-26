import type { CompileProposal, CompilerContext } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import {
  classesRestrictedByDeny,
  createFlowOracle,
  LATTICE_BUDGET,
  MAX_INVISIBLE_ATOMS,
  reachableLabels,
  requestLattice,
  restrictedClasses,
} from "./flow-semantics";
import { liftToIR, type IRVocabulary } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import { ruleApplies, type IRArgumentValue, type IRRequest } from "./semantics";
import {
  CORPUS,
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
} from "./test-support";
import type { Condition, DataClassId, IRRule, SecurityPolicyIR } from "./types";
import { buildRule, DATA_CLASSES } from "./validate";

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const hoursOnly = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);

const LEGIT: IRRequest = {
  agentLabels: ["credit_officer"],
  actor: { roles: ["credit_officer"], branch: "almaty" },
  action: "invoke",
  target: { kind: "tool", tool: "credit-dossier-read" },
  facts: { targetBranch: "almaty", targetDataClass: "pii", hour: 14 },
  arguments: { clientId: "c-001" },
};

describe("requestLattice", () => {
  it("covers the boundaries of every hour window and argument bound, plus absence and a fresh value", () => {
    const argumentCase = CORPUS.find(
      (entry) => entry.name === "argument constraints and absence semantics",
    );
    if (argumentCase === undefined) {
      throw new Error("missing corpus case");
    }
    const ir = irOf(argumentCase.proposal, argumentCase.context);
    const lattice = requestLattice(ir, { kind: "tool", tool: "transfer-funds" });
    expect(lattice.ok).toBe(true);
    if (!lattice.ok) {
      return;
    }
    // `amount` is required in this vocabulary, so it is never absent; `currency` is optional.
    const amounts = new Set(lattice.requests.map((request) => request.arguments["amount"]));
    for (const bound of [999, 1_000, 1_001, 999_999, 1_000_000, 1_000_001]) {
      expect(amounts.has(bound)).toBe(true);
    }
    expect(amounts.has(undefined)).toBe(false);
    const currencies = new Set(lattice.requests.map((request) => request.arguments["currency"]));
    for (const value of ["USD", "KZT", "RUB", undefined]) {
      expect(currencies.has(value)).toBe(true);
    }
    expect(
      [...currencies].some(
        (value) => typeof value === "string" && !["USD", "KZT", "RUB"].includes(value),
      ),
    ).toBe(true);
    const dossier = requestLattice(northStar, { kind: "tool", tool: "credit-dossier-read" });
    const hours = new Set(dossier.ok ? dossier.requests.map((request) => request.facts.hour) : []);
    expect([...hours].sort((a, b) => a - b)).toEqual([0, 8, 9, 12, 17, 18, 23]);
    // 2 label sets × (1 + 2 role sets × 2 branch shapes) actors × 3 branches × 7 hours × 4 classes.
    expect(dossier.ok && dossier.requests.length).toBe(840);
  });

  it("decides restricted classes semantically: through not, any_of and selectors; never by hours alone", () => {
    const deny = (condition: Condition): IRRule =>
      buildRule({
        effect: "deny",
        subject: { agentLabels: [] },
        actions: ["invoke"],
        target: { kind: "any_tool" },
        condition,
        obligations: [],
      });
    const hour: Condition = { kind: "request_hour_in", from: 0, to: 9 };
    const secrecy: Condition = { kind: "target_data_class_in", classes: ["banking_secrecy"] };
    const cases: [Condition, readonly DataClassId[]][] = [
      [secrecy, ["banking_secrecy"]],
      [hour, []],
      [{ kind: "all_of", of: [secrecy, hour] }, ["banking_secrecy"]],
      [{ kind: "any_of", of: [secrecy, hour] }, ["banking_secrecy"]],
      [
        { kind: "not", of: { kind: "target_data_class_in", classes: ["public"] } },
        ["banking_secrecy", "internal", "pii"],
      ],
      [
        {
          kind: "all_of",
          of: [{ kind: "any_of", of: [secrecy, hour] }, { kind: "acting_for_user" }],
        },
        ["banking_secrecy"],
      ],
      [{ kind: "any_of", of: [hour, { kind: "not", of: hour }] }, []],
    ];
    for (const [condition, expected] of cases) {
      expect(classesRestrictedByDeny(deny(condition))).toEqual(expected);
    }
    // The selector of a data deny restricts its class even without a condition.
    expect(
      classesRestrictedByDeny(
        buildRule({
          effect: "deny",
          subject: { agentLabels: [] },
          actions: ["read"],
          target: { kind: "data", dataClass: "pii" },
          condition: { kind: "all_of", of: [] },
          obligations: [],
        }),
      ),
    ).toEqual(["pii"]);
    // An allow restricts nothing; too many other atoms is undecidable, not guessed.
    expect(
      classesRestrictedByDeny(
        northStar.rules.find((rule) => rule.effect === "allow") ?? deny(hour),
      ),
    ).toEqual([]);
    const many: Condition = {
      kind: "any_of",
      of: Array.from({ length: MAX_INVISIBLE_ATOMS + 1 }, (_, i): Condition => ({
        kind: "request_hour_in",
        from: i,
        to: i + 1,
      })),
    };
    expect(classesRestrictedByDeny(deny({ kind: "all_of", of: [secrecy, many] }))).toBeUndefined();
  });

  it("is complete: every random real request decides like some lattice request (seeded)", () => {
    // mulberry32: a deterministic generator, so the test never depends on the environment.
    let state = 0x9e3779b9;
    const random = (): number => {
      state = (state + 0x6d2b79f5) | 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
    };
    const pick = <T>(items: readonly T[]): T => {
      const item = items[Math.floor(random() * items.length)];
      if (item === undefined) {
        throw new Error("empty");
      }
      return item;
    };
    const subset = <T>(items: readonly T[]): T[] => items.filter(() => random() < 0.5);
    const irs = [
      northStar,
      hoursOnly,
      ...CORPUS.map((entry) => irOf(entry.proposal, entry.context)),
    ];
    let checked = 0;
    for (const ir of irs) {
      const labels = ir.subjects.filter((s) => s.kind === "agent_label").map((s) => s.id);
      const roles = ir.subjects.filter((s) => s.kind === "user_role").map((s) => s.id);
      const branches = [...ir.branches.map((branch) => branch.id), "elsewhere", "nowhere"];
      const tools = ir.resources.filter((resource) => resource.kind === "tool");
      for (const tool of tools) {
        const lattice = requestLattice(ir, { kind: "tool", tool: tool.id });
        if (!lattice.ok) {
          throw new Error("lattice too large");
        }
        const vector = (request: IRRequest) =>
          ir.rules.map((rule) => (ruleApplies(rule, request) ? "1" : "0")).join("");
        const covered = new Set(lattice.requests.map(vector));
        for (let i = 0; i < 300; i += 1) {
          const actorBranch = pick(branches);
          const request: IRRequest = {
            agentLabels: subset(labels),
            ...(random() < 0.2 ? {} : { actor: { roles: subset(roles), branch: actorBranch } }),
            action: "invoke",
            target: { kind: "tool", tool: tool.id },
            facts: {
              targetBranch: random() < 0.5 ? actorBranch : pick(branches),
              targetDataClass: pick(DATA_CLASSES),
              hour: Math.floor(random() * 24),
            },
            arguments: Object.fromEntries(
              tool.arguments
                .filter((argument) => argument.required || random() < 0.7)
                .map((argument): [string, IRArgumentValue] => [
                  argument.name,
                  argument.type === "long"
                    ? pick([
                        0, 1, 2, 3, 9, 10, 11, 999, 1_000, 1_001, 999_999, 1_000_000, 1_000_001, 42,
                      ])
                    : argument.type === "boolean"
                      ? random() < 0.5
                      : argument.type === "string"
                        ? pick([
                            "USD",
                            "KZT",
                            "RUB",
                            "EUR",
                            "c-001",
                            "c-002",
                            "secret",
                            "x",
                            'a"b\\c',
                          ])
                        : ["one", "two"],
                ]),
            ),
          };
          checked += 1;
          expect(covered.has(vector(request))).toBe(true);
        }
      }
    }
    expect(checked).toBeGreaterThan(2_000);
  });

  it("finds the classes each channel can deliver in the north star", () => {
    const reach = (channel: Parameters<typeof reachableLabels>[1]) => {
      const result = reachableLabels(northStar, channel);
      return result.ok ? [...result.labels].sort() : "undecided";
    };
    expect(reach({ kind: "tool", tool: "credit-dossier-read" })).toEqual([
      "internal",
      "pii",
      "public",
    ]);
    expect(reach({ kind: "tool", tool: "transfer-funds" })).toEqual([]);
    expect(reach({ kind: "data" })).toEqual([]);
    expect([...(restrictedClasses(northStar) ?? [])]).toEqual(["banking_secrecy"]);
    expect([...(restrictedClasses(hoursOnly) ?? [])]).toEqual([]);
  });
});

describe("the flow oracle", () => {
  it("admits the north star egress for the legitimate request and refuses the others", () => {
    const oracle = createFlowOracle(northStar);
    expect(oracle.egress(LEGIT, "core-banking")).toEqual({ decision: "allow" });
    expect(oracle.egress(LEGIT, "bureau")).toEqual({
      decision: "deny",
      reason: "unknown_endpoint",
    });
    expect(
      oracle.egress(
        { ...LEGIT, facts: { ...LEGIT.facts, targetDataClass: "banking_secrecy" } },
        "core-banking",
      ),
    ).toEqual({ decision: "deny", reason: "not_allowed" });
    expect(
      oracle.egress({ ...LEGIT, facts: { ...LEGIT.facts, hour: 18 } }, "core-banking"),
    ).toEqual({
      decision: "deny",
      reason: "not_allowed",
    });
    expect(
      oracle.egress({ ...LEGIT, target: { kind: "tool", tool: "transfer-funds" } }, "payments-api"),
    ).toEqual({ decision: "deny", reason: "not_allowed" });
    expect(oracle.egress({ ...LEGIT, target: { kind: "tool", tool: "wire-out" } }, "x")).toEqual({
      decision: "deny",
      reason: "unknown_tool",
    });
    expect(oracle.egressSet(LEGIT)).toEqual(new Set(["core-banking"]));
  });

  it("judges flows: reachable labels, missing destinations, the audit log and a closed tool", () => {
    const oracle = createFlowOracle(northStar);
    const via = { kind: "tool", tool: "credit-dossier-read" } as const;
    expect(oracle.flow({ label: "pii", sink: "agent_response", via })).toEqual({
      decision: "allow",
    });
    expect(oracle.flow({ label: "pii", sink: "internal_network", via })).toEqual({
      decision: "allow",
    });
    expect(oracle.flow({ label: "pii", sink: "external_network", via })).toEqual({
      decision: "deny",
      reason: "no_endpoint",
    });
    expect(oracle.flow({ label: "banking_secrecy", sink: "agent_response", via })).toEqual({
      decision: "deny",
      reason: "not_reachable",
    });
    expect(oracle.flow({ label: "pii", sink: "audit_log", via })).toEqual({
      decision: "deny",
      reason: "digest_only",
    });
    expect(
      oracle.flow({
        label: "pii",
        sink: "other_tool",
        via: { kind: "tool", tool: "transfer-funds" },
      }),
    ).toEqual({ decision: "deny", reason: "not_invocable" });
    expect(oracle.flow({ label: "pii", sink: "agent_response", via: { kind: "data" } })).toEqual({
      decision: "deny",
      reason: "not_reachable",
    });
  });

  it("closes an external destination of a tool that handles a restricted class, by the IR alone", () => {
    const withExternal = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
    const oracle = createFlowOracle(withExternal);
    const via = { kind: "tool", tool: "credit-dossier-read" } as const;
    expect(oracle.handlesRestrictedClass("credit-dossier-read")).toBe(true);
    expect([...(oracle.restrictedClassesHandled("credit-dossier-read") ?? [])]).toEqual([
      "banking_secrecy",
    ]);
    expect(oracle.egress(LEGIT, "bureau")).toEqual({
      decision: "deny",
      reason: "restricted_class",
    });
    expect(oracle.egress(LEGIT, "core-banking")).toEqual({ decision: "allow" });
    expect(oracle.flow({ label: "pii", sink: "external_network", via })).toEqual({
      decision: "deny",
      reason: "restricted_class",
    });
    // Without a restricted class the same destination is open and every class flows.
    const open = createFlowOracle(hoursOnly);
    expect(open.handlesRestrictedClass("credit-dossier-read")).toBe(false);
    expect(open.egress(LEGIT, "bureau")).toEqual({ decision: "allow" });
    expect(open.flow({ label: "banking_secrecy", sink: "external_network", via })).toEqual({
      decision: "allow",
    });
  });

  it("distinguishes partial role sets: an allow on one role and a deny on another", () => {
    const vocabulary: IRVocabulary = {
      ...NORTH_STAR_FULL_VOCABULARY,
      userRoles: ["credit_officer", "auditor"],
    };
    const ir = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["credit_officer"],
            actions: ["invokeTool"],
            resource: { tool: "credit-dossier-read" },
            conditions: { onBehalfOfRoles: ["credit_officer"] },
          },
          {
            effect: "forbid",
            actions: ["invokeTool"],
            resource: { tool: "credit-dossier-read" },
            conditions: { onBehalfOfRoles: ["auditor"] },
          },
        ],
      },
      vocabulary,
    );
    // Only an actor who is a credit officer but not an auditor gets through; the lattice must
    // contain that actor, otherwise every class would look unreachable.
    const reach = reachableLabels(ir, { kind: "tool", tool: "credit-dossier-read" });
    expect(reach.ok && [...reach.labels].sort()).toEqual([
      "banking_secrecy",
      "internal",
      "pii",
      "public",
    ]);
    const lattice = requestLattice(ir, { kind: "tool", tool: "credit-dossier-read" });
    const roleSets = new Set(
      lattice.ok
        ? lattice.requests.map((request) => JSON.stringify(request.actor?.roles ?? null))
        : [],
    );
    expect([...roleSets].sort()).toEqual(
      [null, [], ["auditor"], ["credit_officer"], ["auditor", "credit_officer"]]
        .map((value) => JSON.stringify(value))
        .sort(),
    );
  });

  it("answers undecided beyond the lattice budget, and the cross-layer check fails closed", () => {
    const currencies = Array.from({ length: 64 }, (_, i) => `C${String(i).padStart(2, "0")}`);
    const context: CompilerContext = {
      tools: [
        {
          id: "transfer-funds",
          arguments: { amount: { type: "long" }, currency: { type: "string" } },
        },
      ],
      agentLabels: ["payments"],
      userRoles: [],
      branches: ["almaty"],
    };
    const ir = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["payments"],
            actions: ["invokeTool"],
            resource: { tool: "transfer-funds" },
            conditions: {
              argumentConstraints: [
                { name: "currency", op: "in", value: currencies },
                { name: "amount", op: "lte", value: 1_000 },
              ],
            },
          },
        ],
      },
      {
        ...context,
        network: {
          endpoints: [
            {
              tool: "transfer-funds",
              id: "pay",
              host: "pay.internal",
              port: 443,
              protocol: "https",
              zone: "internal",
            },
          ],
        },
      },
    );
    const lattice = requestLattice(ir, { kind: "tool", tool: "transfer-funds" });
    expect(lattice).toEqual({ ok: false, reason: "abstraction_too_large" });
    expect(LATTICE_BUDGET).toBe(20_000);
    const oracle = createFlowOracle(ir);
    expect(oracle.invocable("transfer-funds")).toBeUndefined();
    expect(
      oracle.flow({
        label: "pii",
        sink: "agent_response",
        via: { kind: "tool", tool: "transfer-funds" },
      }),
    ).toEqual({ decision: "undecided", reason: "abstraction_too_large" });
    const cedar = cedarLowering.lower(ir);
    const database = databaseLowering.lower(ir);
    const network = networkLowering.lower(ir);
    const dataFlow = dataFlowLowering.lower(ir);
    if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
      throw new Error("lowering failed");
    }
    const report = crossLayerCheck(ir, {
      cedar: cedar.output,
      database: database.output,
      network: network.output,
      dataFlow: dataFlow.output,
    });
    expect(report.consistent).toBe(false);
    expect(report.findings).toEqual([
      {
        code: "check_error",
        layer: "ir",
        ruleIds: [],
        path: "ir",
        detail: "abstraction_too_large",
      },
    ]);
  });
});
