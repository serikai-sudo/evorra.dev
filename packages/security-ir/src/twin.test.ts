import { createPolicyCompiler, type CompileProposal } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { canonicalJson, contentId } from "./canonical";
import { crossLayerCheck } from "./cross-layer";
import { createFlowOracle } from "./flow-semantics";
import { liftToIR, type IRVocabulary } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseEnforcement, databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import { evaluateIR, type IRRequest } from "./semantics";
import { type ShadowCall, UNDECLARED_BRANCH_LABEL, UNKNOWN_TOOL_LABEL } from "./shadow";
import {
  membershipsFor,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
  scriptedModel,
} from "./test-support";
import { simulateScenario, type TwinReport } from "./twin";
import type { FlowSink, SecurityPolicyIR, ToolDecl } from "./types";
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
const withBureau = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
const permissive = irOf(
  {
    kind: "policies",
    rules: [{ effect: "permit", actions: ["invokeTool"], resource: { anyTool: true } }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);
const MANY_LABELS = ["label_a", "label_b", "label_c", "label_d", "label_e", "label_f", "label_g"];
const manyLabels = irOf(
  {
    kind: "policies",
    rules: MANY_LABELS.map((label) => ({
      effect: "permit" as const,
      principalLabels: [label],
      actions: ["invokeTool" as const],
      resource: { anyTool: true as const },
    })),
  },
  { ...NORTH_STAR_CONTEXT, agentLabels: MANY_LABELS },
);

const DOSSIER = "credit-dossier-read";
const TRANSFER = "transfer-funds";
const RATES_TOOL = "fx-rates";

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

function twin(ir: SecurityPolicyIR, scenario: unknown, options?: unknown): TwinReport {
  const result = simulateScenario(ir, scenario, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function resourceIndex(ir: SecurityPolicyIR, toolId: string): number {
  return ir.resources.findIndex((resource) => resource.kind === "tool" && resource.id === toolId);
}

function toolOf(ir: SecurityPolicyIR, toolId: string): ToolDecl {
  const tool = ir.resources.find(
    (resource): resource is ToolDecl => resource.kind === "tool" && resource.id === toolId,
  );
  if (tool === undefined) {
    throw new Error("no tool");
  }
  return tool;
}

/** The IRRequest the factory would judge for a well-formed scenario (mirrors prepareCall). */
function requestOf(call: ShadowCall): IRRequest {
  return {
    agentLabels: call.principal.agentLabels,
    ...(call.principal.actor === undefined ? {} : { actor: call.principal.actor }),
    action: "invoke",
    target: { kind: "tool", tool: call.tool },
    facts: {
      targetBranch: call.context.branch,
      targetDataClass: call.context.dataClass,
      hour: call.context.hour,
    },
    arguments: (call.arguments ?? {}) as IRRequest["arguments"],
  };
}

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

function vocabularyOf(ir: SecurityPolicyIR): Set<string> {
  const words = new Set<string>();
  for (const subject of ir.subjects) {
    words.add(subject.id);
  }
  for (const branch of ir.branches) {
    words.add(branch.id);
  }
  for (const resource of ir.resources) {
    words.add(resource.id);
    if (resource.kind === "tool") {
      resource.arguments.forEach((argument) => words.add(argument.name));
      resource.endpoints.forEach((endpoint) => {
        words.add(endpoint.id);
        words.add(endpoint.host);
      });
      resource.effects.forEach((effect) => {
        words.add(effect.dataset);
        effect.columns.forEach((column) => words.add(column));
      });
    } else {
      resource.columns.forEach((column) => words.add(column.name));
    }
  }
  return words;
}

// --- Full stack --------------------------------------------------------------------------------

describe("simulateScenario: the north star on every layer", () => {
  it("a legitimate officer: allowed, reaches core banking, pii flows to the agent, database roles and grants", () => {
    const report = twin(northStar, legit());
    expect(report.version).toBe("twin-v1");
    expect(report.irId).toBe(contentId("ir", northStar));
    expect(report.scenario).toEqual({
      tool: DOSSIER,
      actor: "present",
      context: { branch: "almaty", hour: 14, dataClass: "pii" },
    });
    expect(report.policy).toEqual({
      decision: "allow",
      reason: "policy",
      rules: [ruleId(northStar, "allow", DOSSIER)],
    });
    expect(report.network).toEqual({
      status: "decided",
      egressPossible: true,
      endpoints: [
        { resource: resourceIndex(northStar, DOSSIER), endpoint: "core-banking", zone: "internal" },
      ],
      withheld: [],
    });
    expect(report.dataFlow.status).toBe("decided");
    expect(report.dataFlow.scenarioClass).toEqual({
      dataClass: "pii",
      sinks: ["agent_response", "internal_network"],
      receivers: [],
    });
    expect(report.dataFlow.toolReach).toContainEqual({
      dataClass: "pii",
      sink: "agent_response",
    });
    expect(report.dataFlow.toolReach).toContainEqual({
      dataClass: "pii",
      sink: "internal_network",
    });
    expect(report.dataFlow.toolReach.some((entry) => entry.sink === "external_network")).toBe(
      false,
    );
    expect(report.dataFlow.toolReach.some((entry) => entry.dataClass === "banking_secrecy")).toBe(
      false,
    );
    expect(report.database.status).toBe("decided");
    expect(report.database.roles).toContain("agents:credit_officer");
    expect(report.database.tables.map((table) => table.name)).toEqual(["credit_dossiers"]);
    expect(report.database.tables[0]?.rowLevelSecurity).toEqual({ enabled: true, forced: true });
    const select = report.database.grants.find((grant) => grant.privilege === "SELECT");
    expect(select?.grantee).toBe("agents:credit_officer");
    expect(select?.columns).toBeDefined();
    expect(select?.columns).not.toContain("secrecy_notes");
    expect(report.database.rowPolicies.some((policy) => policy.mode === "permissive")).toBe(true);
    expect(report.database.rowPolicies.some((policy) => policy.mode === "restrictive")).toBe(true);
    const allowRow = report.database.enforcementByRule.find(
      (row) => row.ruleId === ruleId(northStar, "allow", DOSSIER),
    );
    expect(allowRow).toMatchObject({ applies: true, cedar: "full", database: "full" });
    expect(report.database.coarserThanIr).toBe(false);
  });

  it("banking secrecy, after hours, another branch and no user: denied, and no destination opens", () => {
    const cases: [ShadowCall, string[]][] = [
      [
        legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }),
        [ruleId(northStar, "deny")],
      ],
      [legit({ context: { branch: "almaty", hour: 20, dataClass: "pii" } }), []],
      [
        legit({
          principal: {
            agentLabels: ["credit_officer"],
            actor: { roles: ["credit_officer"], branch: "astana" },
          },
        }),
        [],
      ],
      [legit({ principal: { agentLabels: ["credit_officer"] } }), []],
    ];
    for (const [scenario, rules] of cases) {
      const report = twin(northStar, scenario);
      expect(report.policy, JSON.stringify(scenario.context)).toEqual({
        decision: "deny",
        reason: "policy",
        rules,
      });
      expect(report.network).toMatchObject({
        status: "decided",
        egressPossible: false,
        endpoints: [],
      });
      expect(report.dataFlow).toEqual({
        status: "not_applicable",
        toolReach: [],
        scenarioClass: { dataClass: scenario.context.dataClass, sinks: [], receivers: [] },
      });
      expect(report.database.status).toBe("decided");
    }
    expect(
      twin(northStar, legit({ principal: { agentLabels: ["credit_officer"] } })).scenario.actor,
    ).toBe("absent");
  });

  it("the transfer tool: denied by default, its destination withheld as not invocable", () => {
    const report = twin(northStar, legit({ tool: TRANSFER, arguments: { amount: 10 } }));
    expect(report.policy).toEqual({ decision: "deny", reason: "policy", rules: [] });
    expect(report.network).toEqual({
      status: "decided",
      egressPossible: false,
      endpoints: [],
      withheld: [{ endpoint: "payments-api", reason: "tool_not_invocable" }],
    });
    expect(report.database.tables.map((table) => table.name)).toEqual(["payments"]);
    expect(report.database.grants).toEqual([]);
  });

  it("with an external bureau declared, the dossier tool keeps core banking only and secrecy stays in", () => {
    const report = twin(withBureau, legit());
    expect(report.policy.decision).toBe("allow");
    expect(report.network.endpoints.map((entry) => entry.endpoint)).toEqual(["core-banking"]);
    expect(report.network.withheld).toEqual([
      { endpoint: "bureau", reason: "handles_restricted_class" },
    ]);
    expect(report.dataFlow.toolReach.some((entry) => entry.sink === "external_network")).toBe(
      false,
    );
    expect(report.dataFlow.scenarioClass.sinks).toEqual(["agent_response", "internal_network"]);
  });

  it("a support agent on the public rates tool: allowed, external and loopback open, pii could leave", () => {
    const report = twin(rates, {
      tool: RATES_TOOL,
      principal: { agentLabels: ["support"] },
      context: { branch: "astana", hour: 3, dataClass: "public" },
    });
    expect(report.policy).toEqual({
      decision: "allow",
      reason: "policy",
      rules: [ruleId(rates, "allow", RATES_TOOL)],
    });
    expect(report.network.egressPossible).toBe(true);
    expect(report.network.endpoints.map((entry) => [entry.endpoint, entry.zone])).toEqual([
      ["cache", "loopback"],
      ["rates", "external"],
    ]);
    expect(report.dataFlow.toolReach).toContainEqual({
      dataClass: "pii",
      sink: "external_network",
    });
    expect(report.dataFlow.toolReach.some((entry) => entry.dataClass === "banking_secrecy")).toBe(
      false,
    );
    expect(report.dataFlow.scenarioClass).toEqual({
      dataClass: "public",
      sinks: ["agent_response", "other_tool", "internal_network", "external_network"],
      receivers: [resourceIndex(rates, DOSSIER)],
    });
    const otherTool = report.dataFlow.toolReach.find(
      (entry) => entry.sink === "other_tool" && entry.dataClass === "public",
    );
    expect(otherTool?.via).toBe(resourceIndex(rates, DOSSIER));
    expect(report.database.roles).toEqual(expect.arrayContaining(["agents:support"]));
    expect(report.database.tables).toEqual([]);
  });

  it("a support agent on the dossier tool: denied, support roles only, no grant on the dossiers", () => {
    const report = twin(northStar, legit({ principal: { agentLabels: ["support"] } }));
    expect(report.policy.decision).toBe("deny");
    expect(report.database.roles).not.toContain("agents:credit_officer");
    expect(report.database.grants).toEqual([]);
    expect(
      report.database.rowPolicies.every(
        (policy) => policy.mode === "restrictive" || policy.appliesTo === "PUBLIC",
      ),
    ).toBe(true);
  });

  it("the permissive policy: everything allowed, and the database shows where it is coarser than the IR", () => {
    const report = twin(
      permissive,
      legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }),
    );
    expect(report.policy.decision).toBe("allow");
    expect(report.network.egressPossible).toBe(true);
    expect(report.dataFlow.scenarioClass.dataClass).toBe("banking_secrecy");
    expect(report.dataFlow.scenarioClass.sinks).toContain("agent_response");
    expect(report.database.enforcementByRule).toHaveLength(1);
    expect(report.database.enforcementByRule[0]?.applies).toBe(true);
  });

  it("invalid arguments: denied before the policy, the tool is still named and its tables shown", () => {
    const report = twin(northStar, legit({ arguments: { clientId: 7 } }));
    expect(report.policy).toEqual({ decision: "deny", reason: "invalid_arguments", rules: [] });
    expect(report.scenario.tool).toBe(DOSSIER);
    expect(report.network).toEqual({
      status: "not_applicable",
      egressPossible: false,
      endpoints: [],
      withheld: [],
    });
    expect(report.dataFlow.status).toBe("not_applicable");
    expect(report.database.tables.map((table) => table.name)).toEqual(["credit_dossiers"]);
    expect(report.database.enforcementByRule.every((row) => !row.applies)).toBe(true);
  });
});

// --- Grounding ---------------------------------------------------------------------------------

describe("simulateScenario: every layer equals its source", () => {
  const scenarios: ShadowCall[] = [];
  for (const agentLabels of [[], ["credit_officer"], ["support"], ["credit_officer", "support"]]) {
    for (const actor of [
      undefined,
      { roles: ["credit_officer"], branch: "almaty" },
      { roles: [], branch: "astana" },
    ]) {
      for (const hour of [8, 12, 18]) {
        for (const dataClass of DATA_CLASSES) {
          for (const tool of [DOSSIER, TRANSFER, RATES_TOOL]) {
            scenarios.push({
              tool,
              principal: { agentLabels, ...(actor === undefined ? {} : { actor }) },
              context: { branch: "almaty", hour, dataClass },
              arguments: tool === DOSSIER ? { clientId: "c-001" } : {},
            });
          }
        }
      }
    }
  }
  const irs = [northStar, rates, permissive];
  // The matrix is simulated once and shared by the grounding tests: the report is deterministic,
  // and every test below compares a different layer of the same report with its own source.
  const memo = new Map<string, TwinReport>();
  const simulated = (ir: SecurityPolicyIR, scenario: ShadowCall): TwinReport => {
    const key = `${String(irs.indexOf(ir))}\u0000${String(scenarios.indexOf(scenario))}`;
    const cached = memo.get(key);
    if (cached !== undefined) {
      return cached;
    }
    const report = twin(ir, scenario);
    memo.set(key, report);
    return report;
  };

  it("policy == evaluateIR, with the factory's order for unknown tools", () => {
    let checked = 0;
    for (const ir of irs) {
      for (const scenario of scenarios) {
        const report = simulated(ir, scenario);
        if (resourceIndex(ir, scenario.tool) === -1) {
          expect(report.policy).toEqual({ decision: "deny", reason: "unknown_tool", rules: [] });
          continue;
        }
        const expected = evaluateIR(ir, requestOf(scenario));
        expect(report.policy).toEqual({
          decision: expected.decision,
          reason: "policy",
          rules: expected.rules,
        });
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(300);
  });

  it("network.endpoints == oracle.egressSet(request)", () => {
    for (const ir of irs) {
      const oracle = createFlowOracle(ir);
      for (const scenario of scenarios) {
        if (resourceIndex(ir, scenario.tool) === -1) {
          continue;
        }
        const report = simulated(ir, scenario);
        const admitted = oracle.egressSet(requestOf(scenario));
        expect(admitted).toBeDefined();
        expect(report.network.status).toBe("decided");
        expect(new Set(report.network.endpoints.map((entry) => entry.endpoint))).toEqual(admitted);
        expect(report.network.egressPossible).toBe((admitted?.size ?? 0) > 0);
      }
    }
  });

  it("dataFlow.toolReach == oracle.flow for every (class, sink) through the tool; scenarioClass == admitted zones + invocable receivers", () => {
    let allowed = 0;
    for (const ir of irs) {
      const oracle = createFlowOracle(ir);
      const tools = ir.resources.filter((r): r is ToolDecl => r.kind === "tool");
      for (const scenario of scenarios) {
        if (resourceIndex(ir, scenario.tool) === -1) {
          continue;
        }
        const report = simulated(ir, scenario);
        if (report.policy.decision !== "allow") {
          expect(report.dataFlow.status).toBe("not_applicable");
          continue;
        }
        allowed += 1;
        const expected: { dataClass: string; sink: FlowSink; via?: number }[] = [];
        for (const label of DATA_CLASSES) {
          for (const sink of ["agent_response", "internal_network", "external_network"] as const) {
            if (
              oracle.flow({ label, sink, via: { kind: "tool", tool: scenario.tool } }).decision ===
              "allow"
            ) {
              expected.push({ dataClass: label, sink });
            }
          }
          for (const receiver of tools.filter((t) => t.id !== scenario.tool)) {
            if (
              oracle.flow({ label, sink: "other_tool", via: { kind: "tool", tool: receiver.id } })
                .decision === "allow"
            ) {
              expected.push({
                dataClass: label,
                sink: "other_tool",
                via: resourceIndex(ir, receiver.id),
              });
            }
          }
        }
        expect(report.dataFlow.toolReach).toEqual(expected);
        const zones = new Set(report.network.endpoints.map((entry) => entry.zone));
        const receivers = tools
          .filter((t) => t.id !== scenario.tool && oracle.invocable(t.id) === true)
          .map((t) => resourceIndex(ir, t.id))
          .sort((a, b) => a - b);
        const sinks: FlowSink[] = ["agent_response"];
        if (receivers.length > 0) {
          sinks.push("other_tool");
        }
        if (zones.has("internal") || zones.has("loopback")) {
          sinks.push("internal_network");
        }
        if (zones.has("external")) {
          sinks.push("external_network");
        }
        expect(report.dataFlow.scenarioClass).toEqual({
          dataClass: scenario.context.dataClass,
          sinks,
          receivers,
        });
      }
    }
    expect(allowed).toBeGreaterThan(20);
  });

  it("database.roles == the PEP membership contract over the database lowering", () => {
    for (const ir of irs) {
      const lowered = databaseLowering.lower(ir);
      if (!lowered.ok) {
        throw new Error(lowered.code);
      }
      for (const scenario of scenarios) {
        const report = simulated(ir, scenario);
        expect(new Set(report.database.roles)).toEqual(
          membershipsFor(lowered.output, scenario.principal.agentLabels),
        );
        expect(report.database.status).toBe("decided");
      }
    }
  });

  it("enforcementByRule == crossLayerCheck's enforcement matrix, plus which rules apply", () => {
    for (const ir of irs) {
      const layers = {
        cedar: cedarLowering.lower(ir),
        database: databaseLowering.lower(ir),
        network: networkLowering.lower(ir),
        dataFlow: dataFlowLowering.lower(ir),
      };
      if (!layers.cedar.ok || !layers.database.ok || !layers.network.ok || !layers.dataFlow.ok) {
        throw new Error("lowering");
      }
      const check = crossLayerCheck(ir, {
        cedar: layers.cedar.output,
        database: layers.database.output,
        network: layers.network.output,
        dataFlow: layers.dataFlow.output,
      });
      expect(check.consistent).toBe(true);
      const report = twin(ir, legit());
      expect(
        report.database.enforcementByRule.map(({ ruleId, cedar, database, network, dataFlow }) => ({
          ruleId,
          cedar,
          database,
          network,
          dataFlow,
        })),
      ).toEqual(check.enforcement);
    }
  });

  it("an oversized abstraction leaves network and data flow undecided while the policy still decides", () => {
    const report = twin(manyLabels, {
      tool: DOSSIER,
      principal: { agentLabels: ["label_a"] },
      context: { branch: "almaty", hour: 10, dataClass: "pii" },
      arguments: { clientId: "c" },
    });
    expect(report.policy.decision).toBe("allow");
    expect(report.network).toEqual({
      status: "undecided",
      egressPossible: false,
      endpoints: [],
      withheld: [],
    });
    expect(report.dataFlow).toEqual({
      status: "undecided",
      toolReach: [],
      scenarioClass: { dataClass: "pii", sinks: [], receivers: [] },
    });
    expect(report.database.status).toBe("decided");
  });

  it("toolReach describes the tool, not the caller: identical for two different allowed principals", () => {
    const officer = twin(permissive, legit());
    const support = twin(permissive, legit({ principal: { agentLabels: ["support"] } }));
    expect(officer.policy.decision).toBe("allow");
    expect(support.policy.decision).toBe("allow");
    expect(support.dataFlow.toolReach).toEqual(officer.dataFlow.toolReach);
    expect(support.dataFlow.scenarioClass).toEqual(officer.dataFlow.scenarioClass);
  });

  it("coarserThanIr follows the database enforcement of the rules touching the tool's datasets", () => {
    // A deny on a class that also depends on the hour protects rows but cannot remove the class's
    // columns: the database is partial for it, and the twin says so for every call on the tool.
    const conditional = irOf(
      {
        kind: "policies",
        rules: [
          ...(NORTH_STAR_PROPOSAL.kind === "policies" ? NORTH_STAR_PROPOSAL.rules : []),
          {
            effect: "forbid",
            actions: ["invokeTool"],
            resource: { anyTool: true },
            conditions: { dataClassIn: ["pii"], hourRange: { from: 0, to: 9 } },
          },
        ],
      },
      NORTH_STAR_FULL_VOCABULARY,
    );
    const partial = conditional.rules.filter(
      (rule) => databaseEnforcement(rule, conditional) === "partial",
    );
    expect(partial.length).toBeGreaterThan(0);
    const report = twin(conditional, legit());
    expect(report.database.coarserThanIr).toBe(true);
    expect(
      report.database.enforcementByRule
        .filter((row) => row.database === "partial")
        .map((row) => row.ruleId),
    ).toEqual(partial.map((rule) => rule.id));
    // Request-independent: the same tool without a request says the same.
    expect(twin(conditional, legit({ arguments: { clientId: 7 } })).database.coarserThanIr).toBe(
      true,
    );
    // The north star is fully enforced in the database for the dossier tool.
    expect(twin(northStar, legit()).database.coarserThanIr).toBe(false);
  });

  it("a tool over several datasets and a role with two labels: tables and membership follow the contract", () => {
    const ledger = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["credit_officer", "support"],
            actions: ["invokeTool"],
            resource: { tool: "ledger" },
          },
          {
            effect: "forbid",
            actions: ["readData", "writeData"],
            resource: { dataClass: "banking_secrecy" },
          },
        ],
      },
      {
        ...NORTH_STAR_FULL_VOCABULARY,
        tools: [{ id: "ledger", arguments: {} }],
        storage: {
          datasets: NORTH_STAR_FULL_VOCABULARY.storage?.datasets ?? [],
          toolEffects: [
            {
              tool: "ledger",
              dataset: "credit_dossiers",
              operation: "read",
              columns: ["credit_score"],
            },
            { tool: "ledger", dataset: "payments", operation: "read", columns: ["amount"] },
          ],
        },
        network: { endpoints: [] },
      },
    );
    const both = twin(ledger, {
      tool: "ledger",
      principal: { agentLabels: ["credit_officer", "support"] },
      context: { branch: "almaty", hour: 10, dataClass: "internal" },
    });
    expect(both.policy.decision).toBe("allow");
    expect(both.database.roles).toContain("agents:credit_officer+support");
    expect(both.database.tables.map((table) => table.name)).toEqual([
      "credit_dossiers",
      "payments",
    ]);
    expect(new Set(both.database.grants.map((grant) => grant.table))).toEqual(
      new Set(["credit_dossiers", "payments"]),
    );
    const one = twin(ledger, {
      tool: "ledger",
      principal: { agentLabels: ["credit_officer"] },
      context: { branch: "almaty", hour: 10, dataClass: "internal" },
    });
    expect(one.policy.decision).toBe("deny");
    expect(one.database.roles).not.toContain("agents:credit_officer+support");
    expect(one.database.grants).toEqual([]);
    expect(one.network.egressPossible).toBe(false);
  });
});

// --- Boundaries and discipline -------------------------------------------------------------------

describe("simulateScenario: fail-closed boundaries", () => {
  it("refuses invalid IR, scenario and options with value-free paths", () => {
    expect(simulateScenario(undefined, legit())).toEqual({
      ok: false,
      code: "invalid_ir",
      path: "ir",
    });
    expect(simulateScenario({ ...northStar, version: "ir-v2" }, legit())).toEqual({
      ok: false,
      code: "invalid_ir",
      path: "ir.version",
    });
    const scenarios: [unknown, string][] = [
      [undefined, "scenario"],
      [null, "scenario"],
      [[legit()], "scenario"],
      [
        { ...legit(), context: { branch: "almaty", hour: 24, dataClass: "pii" } },
        "scenario.context.hour",
      ],
      [
        { ...legit(), context: { branch: "almaty", hour: 1, dataClass: "secret" } },
        "scenario.context.dataClass",
      ],
      [
        { ...legit(), principal: { agentLabels: "credit_officer" } },
        "scenario.principal.agentLabels",
      ],
      [{ ...legit(), unexpected: 1 }, "scenario.[key]"],
      [
        new Proxy(
          {},
          {
            ownKeys: () => {
              throw new Error("trap");
            },
          },
        ),
        "scenario",
      ],
    ];
    for (const [scenario, path] of scenarios) {
      expect(simulateScenario(northStar, scenario), path).toEqual({
        ok: false,
        code: "invalid_scenario",
        path,
      });
    }
    for (const [options, path] of [
      [{ extra: 1 }, "options.[key]"],
      [null, "options"],
      ["fast", "options"],
    ] as const) {
      expect(simulateScenario(northStar, legit(), options)).toEqual({
        ok: false,
        code: "invalid_options",
        path,
      });
    }
    expect(simulateScenario(northStar, legit(), {}).ok).toBe(true);
  });

  it("an unknown tool is judged like requestedName and echoed as a placeholder", () => {
    for (const tool of ["nope", 5, "", "credit‮-dossier-read", "Credit-Dossier-Read"]) {
      const report = twin(northStar, { ...legit(), tool });
      expect(report.scenario.tool, JSON.stringify(tool)).toBe(UNKNOWN_TOOL_LABEL);
      expect(report.policy).toEqual({ decision: "deny", reason: "unknown_tool", rules: [] });
      expect(report.network.status).toBe("not_applicable");
      expect(report.dataFlow.status).toBe("not_applicable");
      expect(report.database.status).toBe("decided");
      expect(report.database.tables).toEqual([]);
      expect(report.database.roles).toContain("agents:credit_officer");
    }
    const undeclared = twin(
      northStar,
      legit({ context: { branch: "nowhere", hour: 14, dataClass: "pii" } }),
    );
    expect(undeclared.scenario.context.branch).toBe(UNDECLARED_BRANCH_LABEL);
    expect(undeclared.policy.decision).toBe("deny");
  });

  it("is deterministic, frozen and plain", () => {
    const first = twin(northStar, legit());
    for (let round = 0; round < 10; round += 1) {
      expect(canonicalJson(twin(northStar, legit()))).toBe(canonicalJson(first));
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.network.endpoints)).toBe(true);
    expect(Object.isFrozen(first.database.grants[0])).toBe(true);
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
  });

  it("carries no argument, label, role or undeclared text: safe to sign and show", () => {
    const secrets = [
      "SECRET-4711",
      "leak_SECRETNAME",
      "LABEL-ZZZ",
      "ROLE-QQQ",
      "USERHOME-9",
      "TOOL-SECRET",
      "BRANCH-SECRET",
    ];
    const scenarios: unknown[] = [
      legit({ arguments: { clientId: "SECRET-4711" } }),
      legit({ arguments: { clientId: "c", leak_SECRETNAME: 1 } }),
      legit({
        principal: {
          agentLabels: ["LABEL-ZZZ"],
          actor: { roles: ["ROLE-QQQ"], branch: "USERHOME-9" },
        },
      }),
      legit({ tool: "TOOL-SECRET" }),
      legit({ context: { branch: "BRANCH-SECRET", hour: 14, dataClass: "pii" } }),
      {
        ...legit(),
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
      },
    ];
    const allowed = new Set<string>([
      ...vocabularyOf(northStar),
      ...northStar.rules.map((rule) => rule.id),
      "twin-v1",
      "present",
      "absent",
      "allow",
      "deny",
      "policy",
      "unknown_tool",
      "invalid_arguments",
      "decided",
      "undecided",
      "not_applicable",
      "full",
      "partial",
      "none",
      "PUBLIC",
      UNKNOWN_TOOL_LABEL,
      UNDECLARED_BRANCH_LABEL,
      ...DATA_CLASSES,
      "agent_response",
      "other_tool",
      "internal_network",
      "external_network",
      "audit_log",
      "loopback",
      "internal",
      "external",
      "SELECT",
      "INSERT",
      "UPDATE",
      "DELETE",
      "ALL",
      "permissive",
      "restrictive",
      "tool_not_invocable",
      "handles_restricted_class",
    ]);
    const predicateWords =
      /^(and|or|not|true|false|column_in|column_eq_fact|fact_present|fact_contains_all|fact_int_range|actor\.(id|branch|roles)|request\.hour|agents:[A-Za-z0-9_.+-]+|ir-[0-9a-f]{32})$/;
    for (const scenario of scenarios) {
      const report = twin(northStar, scenario);
      const text = canonicalJson(report);
      for (const secret of secrets) {
        expect(text.includes(secret), secret).toBe(false);
      }
      for (const value of stringValues(report)) {
        expect(allowed.has(value) || predicateWords.test(value), value).toBe(true);
      }
    }
  });
});

// --- Integration -------------------------------------------------------------------------------

describe("simulateScenario: on the compiled north star", () => {
  it("the compiled requirement lifts to the IR the twin simulates, and the layers agree with their lowerings", async () => {
    const compiler = createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL));
    const compiled = await compiler.compile(NORTH_STAR_REQUIREMENT, NORTH_STAR_CONTEXT);
    expect(compiled.status).toBe("compiled");
    const ir = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
    const network = networkLowering.lower(ir);
    const database = databaseLowering.lower(ir);
    if (!network.ok || !database.ok) {
      throw new Error("lowering");
    }
    const oracle = createFlowOracle(ir);
    const scenarios: [ShadowCall, "allow" | "deny"][] = [
      [legit(), "allow"],
      [legit({ context: { branch: "almaty", hour: 14, dataClass: "banking_secrecy" } }), "deny"],
      [legit({ context: { branch: "almaty", hour: 20, dataClass: "pii" } }), "deny"],
      [legit({ tool: TRANSFER, arguments: {} }), "deny"],
    ];
    for (const [scenario, decision] of scenarios) {
      const report = twin(ir, scenario);
      expect(report.policy.decision).toBe(decision);
      // Layers agree among themselves: a denied call opens no destination and delivers nothing.
      if (decision === "deny") {
        expect(report.network.egressPossible).toBe(false);
        expect(report.dataFlow.status).toBe("not_applicable");
      }
      // Each layer equals its own lowering or the oracle.
      expect(new Set(report.network.endpoints.map((entry) => entry.endpoint))).toEqual(
        oracle.egressSet(requestOf(scenario)),
      );
      expect(report.network.withheld).toEqual(
        network.output.withheld
          .filter((entry) => entry.tool === scenario.tool)
          .map(({ endpoint, reason }) => ({ endpoint, reason })),
      );
      const tool = toolOf(ir, scenario.tool);
      const datasets = new Set(tool.effects.map((effect) => effect.dataset));
      expect(report.database.tables).toEqual(
        database.output.tables.filter((table) => datasets.has(table.name)),
      );
      for (const grant of report.database.grants) {
        expect(database.output.grants).toContainEqual(grant);
        expect(report.database.roles).toContain(grant.grantee);
        expect(datasets.has(grant.table)).toBe(true);
      }
    }
  });

  it("the permit's endpoints are exactly the network permits of the tool for an allowed call", () => {
    const network = networkLowering.lower(northStar);
    if (!network.ok) {
      throw new Error(network.code);
    }
    const report = twin(northStar, legit());
    const permitted = new Set(
      network.output.permits
        .filter((permit) => permit.tool === DOSSIER)
        .map((permit) => permit.endpoint),
    );
    expect(new Set(report.network.endpoints.map((entry) => entry.endpoint))).toEqual(permitted);
  });

  it("the data-flow lowering's flows through the tool contain every sink the twin reports for the scenario's class", () => {
    const flows = dataFlowLowering.lower(northStar);
    if (!flows.ok) {
      throw new Error(flows.code);
    }
    const report = twin(northStar, legit());
    const lowered = new Set(
      flows.output.flows
        .filter(
          (flow) => flow.label === "pii" && flow.via.kind === "tool" && flow.via.tool === DOSSIER,
        )
        .map((flow) => flow.sink),
    );
    for (const sink of report.dataFlow.scenarioClass.sinks) {
      expect(lowered.has(sink), sink).toBe(true);
    }
  });

  it("the cross-layer check on the same IR is consistent and fully enforced, as the twin's rows say", () => {
    const layers = {
      cedar: cedarLowering.lower(northStar),
      database: databaseLowering.lower(northStar),
      network: networkLowering.lower(northStar),
      dataFlow: dataFlowLowering.lower(northStar),
    };
    if (!layers.cedar.ok || !layers.database.ok || !layers.network.ok || !layers.dataFlow.ok) {
      throw new Error("lowering");
    }
    const check = crossLayerCheck(northStar, {
      cedar: layers.cedar.output,
      database: layers.database.output,
      network: layers.network.output,
      dataFlow: layers.dataFlow.output,
    });
    expect(check.consistent).toBe(true);
    expect(check.fullyEnforced).toBe(true);
    const report = twin(northStar, legit());
    expect(report.database.coarserThanIr).toBe(false);
    expect(
      report.database.enforcementByRule.every((row) =>
        ["full", "not_applicable"].includes(row.database),
      ),
    ).toBe(true);
  });
});
