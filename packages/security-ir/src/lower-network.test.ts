import type { CompileProposal } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { createFlowOracle, requestLattice } from "./flow-semantics";
import { liftToIR, type IRVocabulary } from "./lift";
import { networkEnforcement, networkLowering } from "./lower-network";
import { ruleApplies, type IRRequest } from "./semantics";
import {
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_RULES,
  RATES_VOCABULARY,
} from "./test-support";
import type { NetworkPolicySpec, SecurityPolicyIR } from "./types";

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function specOf(ir: SecurityPolicyIR): NetworkPolicySpec {
  const result = networkLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.output;
}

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

/** Egress-guard semantics of a spec: a permit's rule applies and no restriction's rule applies. */
function specAllows(
  ir: SecurityPolicyIR,
  spec: NetworkPolicySpec,
  request: IRRequest,
  tool: string,
  endpoint: string,
): boolean {
  const rules = new Map(ir.rules.map((rule) => [rule.id, rule]));
  const applies = (id: string) => {
    const rule = rules.get(id);
    return rule !== undefined && ruleApplies(rule, request);
  };
  return (
    spec.permits.some(
      (permit) => permit.tool === tool && permit.endpoint === endpoint && applies(permit.rule),
    ) &&
    !spec.restrictions.some((restriction) => restriction.tool === tool && applies(restriction.rule))
  );
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const withExternal = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
const hoursOnly = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);

describe("networkLowering: the north star", () => {
  it("opens the dossier upstream only while the credit-officer allow applies", () => {
    const spec = specOf(northStar);
    const allow = ruleId(northStar, "allow", "credit-dossier-read");
    expect(spec.version).toBe("net-v1");
    expect(spec.defaultAction).toBe("deny");
    expect(spec.permits).toEqual([
      {
        tool: "credit-dossier-read",
        endpoint: "core-banking",
        host: "core-banking.internal",
        port: 443,
        protocol: "https",
        zone: "internal",
        rule: allow,
        sources: [allow],
      },
    ]);
  });

  it("closes the dossier upstream while the banking-secrecy deny applies, and only there", () => {
    const spec = specOf(northStar);
    const deny = ruleId(northStar, "deny");
    expect(spec.restrictions).toEqual([
      { tool: "credit-dossier-read", rule: deny, sources: [deny] },
    ]);
  });

  it("withholds every destination of a tool no rule can allow", () => {
    const spec = specOf(northStar);
    expect(spec.withheld).toEqual([
      { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
    ]);
    expect(spec.permits.some((permit) => permit.tool === "transfer-funds")).toBe(false);
    expect(spec.restrictions.some((restriction) => restriction.tool === "transfer-funds")).toBe(
      false,
    );
  });

  it("is frozen output of the network layer", () => {
    const result = networkLowering.lower(northStar);
    expect(networkLowering.layer).toBe("network");
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(Object.isFrozen(result.output)).toBe(true);
      expect(Object.isFrozen(result.output.permits)).toBe(true);
    }
  });
});

describe("networkLowering: the restricted-class invariant", () => {
  it("withholds an external destination of a tool that handles a restricted class", () => {
    const spec = specOf(withExternal);
    expect(spec.withheld).toEqual([
      { tool: "credit-dossier-read", endpoint: "bureau", reason: "handles_restricted_class" },
      { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
    ]);
    // The internal destination of the same tool stays open.
    expect(spec.permits.map((permit) => permit.endpoint)).toEqual(["core-banking"]);
  });

  it("opens the external destination of a tool that handles no restricted class", () => {
    const spec = specOf(rates);
    const allow = ruleId(rates, "allow", "fx-rates");
    expect(
      spec.permits
        .filter((permit) => permit.tool === "fx-rates")
        .map((permit) => [permit.endpoint, permit.zone, permit.rule]),
    ).toEqual([
      ["cache", "loopback", allow],
      ["rates", "external", allow],
    ]);
    // The banking-secrecy deny targets every tool, so it closes the rates tool too.
    expect(spec.restrictions.map((restriction) => restriction.tool)).toEqual([
      "credit-dossier-read",
      "fx-rates",
    ]);
  });

  it("opens an external destination when no class is restricted anywhere", () => {
    const spec = specOf(hoursOnly);
    expect(spec.withheld).toEqual([
      { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
    ]);
    expect(spec.permits.map((permit) => permit.endpoint)).toEqual(["bureau", "core-banking"]);
    expect(spec.restrictions).toEqual([
      {
        tool: "credit-dossier-read",
        rule: ruleId(hoursOnly, "deny", "credit-dossier-read"),
        sources: [ruleId(hoursOnly, "deny", "credit-dossier-read")],
      },
    ]);
  });
});

describe("networkLowering: agreement with the oracle", () => {
  it.each([
    ["north star", northStar],
    ["with an external destination", withExternal],
    ["rates tool", rates],
    ["hours only", hoursOnly],
  ])("decides every lattice request like the IR: %s", (_name, ir) => {
    const spec = specOf(ir);
    const oracle = createFlowOracle(ir);
    let compared = 0;
    for (const resource of ir.resources) {
      if (resource.kind !== "tool") {
        continue;
      }
      const lattice = requestLattice(ir, { kind: "tool", tool: resource.id });
      expect(lattice.ok).toBe(true);
      if (!lattice.ok) {
        continue;
      }
      for (const request of lattice.requests) {
        const admitted = oracle.egressSet(request);
        expect(admitted).toBeDefined();
        for (const endpoint of resource.endpoints) {
          compared += 1;
          expect(specAllows(ir, spec, request, resource.id, endpoint.id)).toBe(
            admitted?.has(endpoint.id) ?? false,
          );
        }
      }
    }
    expect(compared).toBeGreaterThan(0);
  });
});

describe("networkLowering: determinism, trace, enforcement and refusals", () => {
  it("is byte-identical for the same IR and for a permuted vocabulary and proposal", () => {
    const permuted = irOf(
      { kind: "policies", rules: [...RATES_RULES].reverse() },
      {
        ...RATES_VOCABULARY,
        network: { endpoints: [...(RATES_VOCABULARY.network?.endpoints ?? [])].reverse() },
      },
    );
    expect(JSON.stringify(specOf(rates))).toBe(JSON.stringify(specOf(rates)));
    expect(JSON.stringify(specOf(permuted))).toBe(JSON.stringify(specOf(rates)));
  });

  it("traces every rule to its permits and restrictions; a data rule to nothing", () => {
    const result = networkLowering.lower(northStar);
    if (!result.ok) {
      throw new Error(result.code);
    }
    const byRule = new Map(result.trace.map((entry) => [entry.ruleId, entry.artifacts]));
    expect(byRule.get(ruleId(northStar, "allow", "credit-dossier-read"))).toEqual(["permits[0]"]);
    expect(byRule.get(ruleId(northStar, "deny"))).toEqual(["restrictions[0]"]);
    const dataRule = northStar.rules.find((rule) => rule.target.kind === "data");
    expect(dataRule).toBeDefined();
    expect(byRule.get(dataRule?.id ?? "")).toEqual([]);
  });

  it("enforces invoke rules on tools with destinations in full, and nothing else", () => {
    const levels = northStar.rules.map((rule) => [
      rule.effect,
      rule.target.kind,
      networkEnforcement(rule, northStar),
    ]);
    expect(levels).toEqual([
      ["deny", "any_tool", "full"],
      ["allow", "tool", "full"],
      ["deny", "data", "not_applicable"],
    ]);
    // A deny aimed only at a tool no rule allows has no destination to close.
    const closed = irOf(
      {
        kind: "policies",
        rules: [
          ...NORTH_STAR_RULES,
          { effect: "forbid", actions: ["invokeTool"], resource: { tool: "transfer-funds" } },
        ],
      },
      NORTH_STAR_FULL_VOCABULARY,
    );
    const transferDeny = closed.rules.find(
      (rule) => rule.target.kind === "tool" && rule.target.tool === "transfer-funds",
    );
    expect(transferDeny && networkEnforcement(transferDeny, closed)).toBe("not_applicable");
  });

  it("refuses obligations, an invalid IR and garbage with fixed codes", () => {
    const [first, ...rest] = northStar.rules;
    if (first === undefined) {
      throw new Error("no rules");
    }
    expect(networkLowering.lower({ ...northStar, version: "ir-v9" })).toEqual({
      ok: false,
      code: "invalid_ir",
    });
    expect(networkLowering.lower("garbage")).toEqual({ ok: false, code: "invalid_ir" });
    const obliged = {
      ...northStar,
      rules: [{ ...first, obligations: [{ kind: "audit", level: "full" }] }, ...rest],
    };
    // An obligation changes the rule's content address, so validation rejects it first.
    expect(networkLowering.lower(obliged)).toEqual({ ok: false, code: "invalid_ir" });
  });
});
