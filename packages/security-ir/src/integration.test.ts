import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { createPolicyEngine } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import type { CompileProposal } from "@mcpshield/policy-compiler";

import {
  BUREAU_ENDPOINT,
  CORPUS,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_NETWORK,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_STORAGE,
  scriptedModel,
} from "./test-support";
import type { NetworkBindings } from "./lift";

/**
 * Cross-package pipeline: requirement → policy-compiler (scripted model) → lift → Cedar and
 * database lowerings → cross-layer check, with the real Cedar engine.
 */

async function pipeline(proposal: CompileProposal, bindings: NetworkBindings = NORTH_STAR_NETWORK) {
  const compiled = await createPolicyCompiler(scriptedModel(proposal)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  const lifted = liftToIR(proposal, {
    ...NORTH_STAR_CONTEXT,
    storage: NORTH_STAR_STORAGE,
    network: bindings,
  });
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const cedar = cedarLowering.lower(lifted.ir);
  const database = databaseLowering.lower(lifted.ir);
  const network = networkLowering.lower(lifted.ir);
  const dataFlow = dataFlowLowering.lower(lifted.ir);
  if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
    throw new Error("lowering failed");
  }
  return {
    compiled,
    ir: lifted.ir,
    cedar: cedar.output,
    database: database.output,
    network: network.output,
    dataFlow: dataFlow.output,
  };
}

/** The four layers of a pipeline run, for crossLayerCheck. */
function layersOf(run: Awaited<ReturnType<typeof pipeline>>) {
  return { cedar: run.cedar, database: run.database, network: run.network, dataFlow: run.dataFlow };
}

describe("pipeline: compiler → IR → layers → check", () => {
  it("the north star: both layers come from one IR and are consistent", async () => {
    const run = await pipeline(NORTH_STAR_PROPOSAL);
    const report = crossLayerCheck(run.ir, layersOf(run));
    expect(report.consistent).toBe(true);
    expect(report.enforcement.every((entry) => entry.database === "full")).toBe(true);
  });

  it("the Cedar layer is exactly what the compiler produced, and the engine accepts it", async () => {
    const { compiled, cedar } = await pipeline(NORTH_STAR_PROPOSAL);
    expect(JSON.stringify(cedar)).toBe(
      JSON.stringify({ policies: compiled.policies, schema: compiled.schema }),
    );
    const engine = await createPolicyEngine();
    const validation = engine.validate(cedar);
    expect(validation.valid).toBe(true);
    expect(
      validation.warnings.filter((warning) => warning.policyId?.startsWith("forbid-") === true),
    ).toEqual([]);
  });

  it("a database spec that grants BYPASSRLS is caught even though Cedar is intact", async () => {
    const run = await pipeline(NORTH_STAR_PROPOSAL);
    const report = crossLayerCheck(run.ir, {
      ...layersOf(run),
      database: {
        ...run.database,
        roles: run.database.roles.map((role) => ({ ...role, bypassRowLevelSecurity: true })),
      },
    });
    expect(report.consistent).toBe(false);
    expect(report.findings.map((finding) => `${finding.code}/${finding.detail}`)).toEqual([
      "excessive_db_privilege/bypass_rls",
    ]);
  });

  it("data-resource rules go through the same pipeline consistently", async () => {
    const dataCase = CORPUS.find((entry) => entry.name === "data resources");
    if (dataCase === undefined) {
      throw new Error("missing corpus case");
    }
    const run = await pipeline(dataCase.proposal);
    expect(crossLayerCheck(run.ir, layersOf(run)).consistent).toBe(true);
    expect(
      run.database.grants.map((grant) => `${grant.grantee}:${grant.table}:${grant.privilege}`),
    ).toEqual(
      expect.arrayContaining([
        "agents:support:credit_dossiers:SELECT",
        "agents:credit_officer:payments:INSERT",
      ]),
    );
  });

  it("is deterministic end to end: two runs give the same IR ids, layers and report", async () => {
    const first = await pipeline(NORTH_STAR_PROPOSAL);
    const second = await pipeline(NORTH_STAR_PROPOSAL);
    expect(JSON.stringify(second.ir)).toBe(JSON.stringify(first.ir));
    expect(JSON.stringify(second.cedar)).toBe(JSON.stringify(first.cedar));
    expect(JSON.stringify(second.database)).toBe(JSON.stringify(first.database));
    expect(JSON.stringify(second.network)).toBe(JSON.stringify(first.network));
    expect(JSON.stringify(second.dataFlow)).toBe(JSON.stringify(first.dataFlow));
    const report = (run: typeof first) => JSON.stringify(crossLayerCheck(run.ir, layersOf(run)));
    expect(report(second)).toBe(report(first));
  });
});

describe("pipeline: four layers (network and data flow)", () => {
  it("the north star: Cedar, database, network and data flow are consistent and fully enforced", async () => {
    const run = await pipeline(NORTH_STAR_PROPOSAL);
    const report = crossLayerCheck(run.ir, layersOf(run));
    expect(report).toMatchObject({ consistent: true, fullyEnforced: true, findings: [] });
    expect(report.enforcement.map((entry) => [entry.network, entry.dataFlow])).toEqual([
      ["full", "full"],
      ["full", "full"],
      ["not_applicable", "full"],
    ]);
    expect(run.network.permits.map((permit) => `${permit.tool}->${permit.endpoint}`)).toEqual([
      "credit-dossier-read->core-banking",
    ]);
    expect(run.network.withheld.map((entry) => entry.reason)).toEqual(["tool_not_invocable"]);
    expect(run.dataFlow.flows.some((flow) => flow.label === "banking_secrecy")).toBe(false);
    expect(run.dataFlow.flows.some((flow) => flow.sink === "external_network")).toBe(false);
  });

  it("a detuned network layer that opens the outside to the dossier tool is caught: secrecy_can_egress", async () => {
    const run = await pipeline(NORTH_STAR_PROPOSAL, {
      endpoints: [...NORTH_STAR_NETWORK.endpoints, BUREAU_ENDPOINT],
    });
    // The lowering itself refuses the external destination.
    expect(run.network.withheld).toContainEqual({
      tool: "credit-dossier-read",
      endpoint: "bureau",
      reason: "handles_restricted_class",
    });
    expect(crossLayerCheck(run.ir, layersOf(run)).consistent).toBe(true);
    const allow = run.ir.rules.find((rule) => rule.effect === "allow");
    if (allow === undefined) {
      throw new Error("no allow");
    }
    const detuned = crossLayerCheck(run.ir, {
      ...layersOf(run),
      network: {
        ...run.network,
        permits: [
          ...run.network.permits,
          {
            tool: BUREAU_ENDPOINT.tool,
            endpoint: BUREAU_ENDPOINT.id,
            host: BUREAU_ENDPOINT.host,
            port: BUREAU_ENDPOINT.port,
            protocol: BUREAU_ENDPOINT.protocol,
            zone: BUREAU_ENDPOINT.zone,
            rule: allow.id,
            sources: [allow.id],
          },
        ],
      },
    });
    expect(detuned.consistent).toBe(false);
    expect(detuned.fullyEnforced).toBe(false);
    expect(detuned.findings.map((finding) => `${finding.code}/${finding.detail}`)).toEqual([
      "secrecy_can_egress/external_endpoint",
      "secrecy_can_egress/external_endpoint",
    ]);
    expect(detuned.findings[0]?.ruleIds).toEqual(
      run.ir.rules
        .filter((rule) => rule.effect === "deny")
        .map((rule) => rule.id)
        .sort(),
    );
    expect(JSON.stringify(detuned.findings)).not.toContain("bureau");
  });

  it("data-resource rules give data-channel flows and no network projection", async () => {
    const dataCase = CORPUS.find((entry) => entry.name === "data resources");
    if (dataCase === undefined) {
      throw new Error("missing corpus case");
    }
    const run = await pipeline(dataCase.proposal);
    const report = crossLayerCheck(run.ir, layersOf(run));
    expect(report.consistent).toBe(true);
    expect(report.enforcement.every((entry) => entry.network === "not_applicable")).toBe(true);
    expect(run.network.permits).toEqual([]);
    expect(run.network.withheld.map((entry) => entry.reason)).toEqual([
      "tool_not_invocable",
      "tool_not_invocable",
    ]);
    expect(
      run.dataFlow.flows.map((flow) => `${flow.label}->${flow.sink} via ${flow.via.kind}`),
    ).toEqual(["internal->agent_response via data", "public->agent_response via data"]);
  });

  it("the four layers and the report are byte-identical across repeated runs", async () => {
    const runs = await Promise.all([1, 2, 3].map(() => pipeline(NORTH_STAR_PROPOSAL)));
    const serialized = runs.map((run) =>
      JSON.stringify({ ...layersOf(run), report: crossLayerCheck(run.ir, layersOf(run)) }),
    );
    expect(new Set(serialized).size).toBe(1);
  });
});
