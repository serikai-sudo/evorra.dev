import type { CompileProposal } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { createFlowOracle } from "./flow-semantics";
import { liftToIR, type IRVocabulary } from "./lift";
import {
  dataFlowEnforcement,
  dataFlowLowering,
  FLOW_SINKS,
  projectedReach,
} from "./lower-dataflow";
import {
  CORPUS,
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_RULES,
  RATES_VOCABULARY,
} from "./test-support";
import type { DataFlowPolicySpec, FlowChannel, FlowSink, SecurityPolicyIR } from "./types";
import { DATA_CLASSES } from "./validate";

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function specOf(ir: SecurityPolicyIR): DataFlowPolicySpec {
  const result = dataFlowLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.output;
}

function edges(spec: DataFlowPolicySpec, label?: string): string[] {
  return spec.flows
    .filter((flow) => label === undefined || flow.label === label)
    .map(
      (flow) =>
        `${flow.label} -> ${flow.sink} via ${flow.via.kind === "tool" ? flow.via.tool : "data"}`,
    );
}

const DATA_SINKS: readonly FlowSink[] = [
  "agent_response",
  "other_tool",
  "internal_network",
  "external_network",
];

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const withExternal = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
const hoursOnly = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
const dataCase = CORPUS.find((entry) => entry.name === "data resources");
if (dataCase === undefined) {
  throw new Error("missing corpus case");
}
const dataResources = irOf(dataCase.proposal, NORTH_STAR_FULL_VOCABULARY);

describe("dataFlowLowering: labels and sinks", () => {
  it("tracks every data class of the IR as a taint label", () => {
    const spec = specOf(northStar);
    expect(spec.version).toBe("flow-v1");
    expect(spec.defaultAction).toBe("deny");
    expect(spec.labels).toEqual(["banking_secrecy", "internal", "pii", "public"]);
  });

  it("fixes the sink catalogue; the audit log receives digests only", () => {
    const spec = specOf(northStar);
    expect(spec.sinks).toEqual(FLOW_SINKS);
    expect(spec.sinks.find((entry) => entry.sink === "audit_log")?.contents).toBe("digest");
    expect(
      spec.sinks.filter((entry) => entry.contents === "data").map((entry) => entry.sink),
    ).toEqual(["agent_response", "external_network", "internal_network", "other_tool"]);
  });
});

describe("dataFlowLowering: the north star", () => {
  it("lets the reachable classes flow to the agent and to the internal upstream, from one allow", () => {
    const spec = specOf(northStar);
    expect(edges(spec)).toEqual([
      "internal -> agent_response via credit-dossier-read",
      "internal -> internal_network via credit-dossier-read",
      "pii -> agent_response via credit-dossier-read",
      "pii -> internal_network via credit-dossier-read",
      "public -> agent_response via credit-dossier-read",
      "public -> internal_network via credit-dossier-read",
    ]);
    const allow = northStar.rules.find((rule) => rule.effect === "allow")?.id;
    expect(spec.flows.every((flow) => flow.sources.length === 1 && flow.sources[0] === allow)).toBe(
      true,
    );
  });

  it("gives banking secrecy no edge at all, and no edge into the audit log", () => {
    const spec = specOf(northStar);
    expect(edges(spec, "banking_secrecy")).toEqual([]);
    expect(spec.flows.some((flow) => flow.sink === "audit_log")).toBe(false);
    // The second tool is never invocable, so nothing flows into it.
    expect(spec.flows.some((flow) => flow.sink === "other_tool")).toBe(false);
  });

  it("keeps the external destination closed for a tool that handles a restricted class", () => {
    expect(specOf(withExternal).flows.some((flow) => flow.sink === "external_network")).toBe(false);
  });
});

describe("dataFlowLowering: other shapes", () => {
  it("a conditional deny leaves every class reachable: nothing is restricted", () => {
    const spec = specOf(hoursOnly);
    expect(
      [...projectedReach(hoursOnly, { kind: "tool", tool: "credit-dossier-read" })].sort(),
    ).toEqual([...DATA_CLASSES].sort());
    expect(edges(spec, "banking_secrecy")).toEqual([
      "banking_secrecy -> agent_response via credit-dossier-read",
      "banking_secrecy -> external_network via credit-dossier-read",
      "banking_secrecy -> internal_network via credit-dossier-read",
    ]);
  });

  it("adds other_tool edges once a second tool becomes invocable, and an external edge for a clean tool", () => {
    const spec = specOf(rates);
    expect([...edges(spec, "pii")].sort()).toEqual([
      "pii -> agent_response via credit-dossier-read",
      "pii -> agent_response via fx-rates",
      "pii -> external_network via fx-rates",
      "pii -> internal_network via credit-dossier-read",
      "pii -> internal_network via fx-rates",
      "pii -> other_tool via credit-dossier-read",
      "pii -> other_tool via fx-rates",
    ]);
    expect(edges(spec, "banking_secrecy")).toEqual([]);
    expect(
      spec.flows.some(
        (flow) =>
          flow.sink === "other_tool" &&
          flow.via.kind === "tool" &&
          flow.via.tool === "transfer-funds",
      ),
    ).toBe(false);
  });

  it("models the direct data channel: allowed classes reach the agent, the forbidden one does not", () => {
    const spec = specOf(dataResources);
    expect(edges(spec).filter((edge) => edge.endsWith("via data"))).toEqual([
      "internal -> agent_response via data",
      "public -> agent_response via data",
    ]);
  });
});

describe("dataFlowLowering: agreement with the oracle", () => {
  it.each([
    ["north star", northStar],
    ["with an external destination", withExternal],
    ["rates tool", rates],
    ["hours only", hoursOnly],
    ["data resources", dataResources],
  ])("emits exactly the flows the oracle admits: %s", (_name, ir) => {
    const spec = specOf(ir);
    const oracle = createFlowOracle(ir);
    const channels: FlowChannel[] = [
      { kind: "data" },
      ...ir.resources
        .filter((resource) => resource.kind === "tool")
        .map((resource) => ({ kind: "tool" as const, tool: resource.id })),
    ];
    let compared = 0;
    for (const label of DATA_CLASSES) {
      for (const sink of DATA_SINKS) {
        for (const via of channels) {
          compared += 1;
          const present = spec.flows.some(
            (flow) =>
              flow.label === label &&
              flow.sink === sink &&
              flow.via.kind === via.kind &&
              (via.kind === "data" || (flow.via.kind === "tool" && flow.via.tool === via.tool)),
          );
          const verdict = oracle.flow({ label, sink, via });
          expect(verdict.decision).not.toBe("undecided");
          expect(present).toBe(verdict.decision === "allow");
        }
      }
    }
    expect(compared).toBeGreaterThan(0);
  });
});

describe("dataFlowLowering: determinism, trace, enforcement and refusals", () => {
  it("is byte-identical for the same IR and for a permuted vocabulary and proposal", () => {
    const permuted = irOf(
      { kind: "policies", rules: [...RATES_RULES].reverse() },
      {
        ...RATES_VOCABULARY,
        tools: [...RATES_VOCABULARY.tools].reverse(),
        network: { endpoints: [...(RATES_VOCABULARY.network?.endpoints ?? [])].reverse() },
      },
    );
    expect(JSON.stringify(specOf(rates))).toBe(JSON.stringify(specOf(rates)));
    expect(JSON.stringify(specOf(permuted))).toBe(JSON.stringify(specOf(rates)));
  });

  it("traces an allow to its flows and a class-restricting deny to the default action", () => {
    const result = dataFlowLowering.lower(northStar);
    if (!result.ok) {
      throw new Error(result.code);
    }
    const byRule = new Map(result.trace.map((entry) => [entry.ruleId, entry.artifacts]));
    const allow = northStar.rules.find((rule) => rule.effect === "allow");
    expect(byRule.get(allow?.id ?? "")).toEqual(
      [0, 1, 2, 3, 4, 5].map((i) => `flows[${String(i)}]`),
    );
    for (const deny of northStar.rules.filter((rule) => rule.effect === "deny")) {
      expect(byRule.get(deny.id)).toEqual(["defaultAction"]);
    }
  });

  it("enforces class denies and reachable allows in full; an hour-only deny has no projection", () => {
    expect(
      northStar.rules.map((rule) => [rule.effect, dataFlowEnforcement(rule, northStar)]),
    ).toEqual([
      ["deny", "full"],
      ["allow", "full"],
      ["deny", "full"],
    ]);
    const hourDeny = hoursOnly.rules.find((rule) => rule.effect === "deny");
    expect(hourDeny && dataFlowEnforcement(hourDeny, hoursOnly)).toBe("not_applicable");
  });

  it("refuses an invalid IR and garbage with fixed codes, and freezes its output", () => {
    expect(dataFlowLowering.layer).toBe("dataflow");
    expect(dataFlowLowering.lower({ ...northStar, version: "ir-v9" })).toEqual({
      ok: false,
      code: "invalid_ir",
    });
    expect(dataFlowLowering.lower(null)).toEqual({ ok: false, code: "invalid_ir" });
    const result = dataFlowLowering.lower(northStar);
    expect(result.ok && Object.isFrozen(result.output.flows)).toBe(true);
  });
});
