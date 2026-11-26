import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { createPolicyEngine } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import type { CompileProposal } from "@mcpshield/policy-compiler";

import {
  CORPUS,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_STORAGE,
  scriptedModel,
} from "./test-support";

/**
 * Cross-package pipeline: requirement → policy-compiler (scripted model) → lift → Cedar and
 * database lowerings → cross-layer check, with the real Cedar engine.
 */

async function pipeline(proposal: CompileProposal) {
  const compiled = await createPolicyCompiler(scriptedModel(proposal)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  const lifted = liftToIR(proposal, { ...NORTH_STAR_CONTEXT, storage: NORTH_STAR_STORAGE });
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const cedar = cedarLowering.lower(lifted.ir);
  const database = databaseLowering.lower(lifted.ir);
  if (!cedar.ok || !database.ok) {
    throw new Error("lowering failed");
  }
  return { compiled, ir: lifted.ir, cedar: cedar.output, database: database.output };
}

describe("pipeline: compiler → IR → layers → check", () => {
  it("the north star: both layers come from one IR and are consistent", async () => {
    const { ir, cedar, database } = await pipeline(NORTH_STAR_PROPOSAL);
    const report = crossLayerCheck(ir, { cedar, database });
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
    const { ir, cedar, database } = await pipeline(NORTH_STAR_PROPOSAL);
    const report = crossLayerCheck(ir, {
      cedar,
      database: {
        ...database,
        roles: database.roles.map((role) => ({ ...role, bypassRowLevelSecurity: true })),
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
    const { ir, cedar, database } = await pipeline(dataCase.proposal);
    expect(crossLayerCheck(ir, { cedar, database }).consistent).toBe(true);
    expect(
      database.grants.map((grant) => `${grant.grantee}:${grant.table}:${grant.privilege}`),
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
    const report = (run: typeof first) =>
      JSON.stringify(crossLayerCheck(run.ir, { cedar: run.cedar, database: run.database }));
    expect(report(second)).toBe(report(first));
  });
});
