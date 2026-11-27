import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { canonicalJson, type NetworkPolicySpec } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { createEgressGuard } from "./guard";
import {
  irOf,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
  ruleId,
  scriptedModel,
  specOf,
} from "./test-support";

/**
 * The guard against the spec security-ir really lowers from the north star: the same
 * `liftToIR → networkLowering` path the Evidence Passport verifies.
 */

const CORE = {
  tool: "credit-dossier-read",
  host: "core-banking.internal",
  port: 443,
  protocol: "https",
};

function northStarSpec(): NetworkPolicySpec {
  return specOf(irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY));
}

describe("egress guard over the lowered north star", () => {
  it("the north-star requirement compiles, so the spec under test is a real product path", async () => {
    const compiler = createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL));
    const result = await compiler.compile(NORTH_STAR_REQUIREMENT, NORTH_STAR_CONTEXT);
    expect(result.status).toBe("compiled");
  });

  it("the dossier tool reaches its core-banking upstream and nothing else", () => {
    const ir = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
    const guard = createEgressGuard(specOf(ir));
    expect(guard.check(CORE)).toEqual({
      allowed: true,
      tool: "credit-dossier-read",
      matches: [{ endpoint: "core-banking", zone: "internal" }],
      rules: [ruleId(ir, "allow", "credit-dossier-read")],
      restrictions: [ruleId(ir, "deny")],
    });
    for (const request of [
      { ...CORE, protocol: "http" },
      { ...CORE, port: 8443 },
      { ...CORE, host: "evil.example" },
      { ...CORE, host: "core-banking.internal.evil.example" },
      { ...CORE, host: "payments.internal" },
      { ...CORE, host: "127.0.0.1" },
      { ...CORE, host: "localhost" },
    ]) {
      expect(guard.check(request), JSON.stringify(request)).toEqual({
        allowed: false,
        reason: "no_destination",
      });
    }
  });

  it("a tool no rule can invoke has no destinations; a tool outside the spec is unknown", () => {
    const guard = createEgressGuard(northStarSpec());
    expect(guard.spec.withheld).toEqual([
      { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
    ]);
    expect(
      guard.check({
        tool: "transfer-funds",
        host: "payments.internal",
        port: 443,
        protocol: "https",
      }),
    ).toEqual({ allowed: false, reason: "no_destination" });
    expect(
      guard.check({ tool: "fx-rates", host: "rates.example.com", port: 443, protocol: "https" }),
    ).toEqual({
      allowed: false,
      reason: "unknown_tool",
    });
  });

  it("a tool handling banking secrecy cannot reach its declared external destination", () => {
    const ir = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
    const spec = specOf(ir);
    expect(spec.withheld).toContainEqual({
      tool: "credit-dossier-read",
      endpoint: "bureau",
      reason: "handles_restricted_class",
    });
    expect(spec.permits.map((permit) => permit.endpoint)).toEqual(["core-banking"]);
    const guard = createEgressGuard(spec);
    expect(guard.check({ ...CORE, host: "bureau.example.com" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check(CORE)).toMatchObject({
      allowed: true,
      matches: [{ endpoint: "core-banking", zone: "internal" }],
    });
  });

  it("a clean tool reaches external and loopback destinations, each only by its declared literal", () => {
    const ir = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
    const guard = createEgressGuard(specOf(ir));
    const rates = { tool: "fx-rates", host: "rates.example.com", port: 443, protocol: "https" };
    expect(guard.check(rates)).toEqual({
      allowed: true,
      tool: "fx-rates",
      matches: [{ endpoint: "rates", zone: "external" }],
      rules: [ruleId(ir, "allow", "fx-rates")],
      restrictions: [ruleId(ir, "deny")],
    });
    const cache = { tool: "fx-rates", host: "127.0.0.1", port: 6379, protocol: "redis" };
    expect(guard.check(cache)).toMatchObject({
      allowed: true,
      matches: [{ endpoint: "cache", zone: "loopback" }],
    });
    for (const request of [
      { ...cache, host: "localhost" },
      { ...cache, host: "::1" },
      { ...cache, host: "127.0.0.2" },
      { ...cache, port: 6380 },
      { ...cache, protocol: "https" },
      { ...rates, host: "api.rates.example.com" },
      { ...rates, host: "rates.example.com", port: 80, protocol: "http" },
    ]) {
      expect(guard.check(request), JSON.stringify(request)).toEqual({
        allowed: false,
        reason: "no_destination",
      });
    }
    // The dossier tool's destinations do not leak to the rates tool and vice versa.
    expect(guard.check({ ...rates, tool: "credit-dossier-read" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, tool: "fx-rates" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check(CORE)).toMatchObject({ allowed: true });
  });

  it("the lowered spec passes the guard's invariants without adjustment", () => {
    for (const [proposal, vocabulary] of [
      [NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY],
      [NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL],
      [RATES_PROPOSAL, RATES_VOCABULARY],
    ] as const) {
      const spec = specOf(irOf(proposal, vocabulary));
      const guard = createEgressGuard(spec);
      expect(canonicalJson(guard.spec)).toBe(canonicalJson(spec));
    }
  });

  it("is byte-identical across runs: same spec, same verdicts", () => {
    const first = northStarSpec();
    const second = northStarSpec();
    expect(canonicalJson(first)).toBe(canonicalJson(second));
    const requests = [
      CORE,
      { ...CORE, host: "evil.example" },
      { tool: "transfer-funds", host: "payments.internal", port: 443, protocol: "https" },
      { tool: "fx-rates", host: "rates.example.com", port: 443, protocol: "https" },
    ];
    const verdicts = (spec: NetworkPolicySpec): string =>
      JSON.stringify(requests.map((request) => createEgressGuard(spec).check(request)));
    expect(verdicts(first)).toBe(verdicts(second));
    expect(verdicts(JSON.parse(JSON.stringify(first)) as NetworkPolicySpec)).toBe(verdicts(first));
  });
});
