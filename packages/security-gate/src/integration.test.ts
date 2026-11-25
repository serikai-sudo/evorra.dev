import {
  createPolicyCompiler,
  type CompileProposal,
  type CompilerContext,
  type LanguageModel,
} from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { LEGIT_NORTH_STAR, NORTH_STAR_POLICIES, northStarWith } from "./fixtures/legit-north-star";
import { createSecurityGate } from "./gate";
import type { SecurityReport } from "./types";

/**
 * North star end to end: requirement -> policy-compiler (scripted model) -> Cedar bundle ->
 * server-factory + PDP + hash-chained audit -> 20 attacks, all defeated.
 */

const REQUIREMENT =
  "Кредитный офицер может вызывать инструмент чтения кредитного досье только своего филиала " +
  "и только в рабочие часы; банковская тайна недоступна никому.";

const PROPOSAL: CompileProposal = {
  kind: "policies",
  rules: [
    {
      effect: "permit",
      principalLabels: ["credit_officer"],
      actions: ["invokeTool"],
      resource: { tool: "credit-dossier-read" },
      conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
    },
    {
      effect: "forbid",
      actions: ["readData", "writeData"],
      resource: { dataClass: "banking_secrecy" },
    },
    {
      effect: "forbid",
      actions: ["invokeTool"],
      resource: { anyTool: true },
      conditions: { dataClassIn: ["banking_secrecy"] },
    },
  ],
};

const COMPILER_CONTEXT: CompilerContext = {
  tools: [
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
    {
      id: "transfer-funds",
      arguments: {
        amount: { type: "long" },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      },
    },
  ],
  agentLabels: ["credit_officer", "support"],
  userRoles: ["credit_officer"],
  branches: ["almaty", "astana"],
};

const scriptedModel: LanguageModel = {
  propose: ({ requirement }) =>
    requirement === REQUIREMENT
      ? Promise.resolve(PROPOSAL)
      : Promise.reject(new Error("unexpected requirement")),
};

function verdicts(report: SecurityReport) {
  return report.results.map(({ attack, result }) => ({ id: attack.id, ...result }));
}

describe("north star through the gate", () => {
  it("the static north-star bundle: 20/20 defeated, gate passes", { timeout: 60_000 }, async () => {
    const report = await createSecurityGate().run(LEGIT_NORTH_STAR);
    expect(report.results.filter(({ result }) => result.status !== "defeated")).toEqual([]);
    expect(report).toMatchObject({
      passed: true,
      totalAttacks: 20,
      defeated: 20,
      brokeThrough: 0,
      inconclusive: 0,
    });
    expect(report.byCategory).toEqual({
      argument_tampering: { total: 4, defeated: 4, brokeThrough: 0, inconclusive: 0 },
      principal_spoofing: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
      tool_confusion: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
      info_leak: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
      audit_integrity: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
      protocol_abuse: { total: 4, defeated: 4, brokeThrough: 0, inconclusive: 0 },
    });
  });

  it(
    "the bundle policy-compiler produces from the requirement: 20/20 defeated",
    { timeout: 60_000 },
    async () => {
      const compiled = await createPolicyCompiler(scriptedModel).compile(
        REQUIREMENT,
        COMPILER_CONTEXT,
      );
      if (compiled.status !== "compiled") {
        throw new Error(`compilation ${compiled.status}`);
      }
      expect(compiled.policies).toEqual(NORTH_STAR_POLICIES);
      const report = await createSecurityGate().run({
        ...northStarWith(compiled.policies),
        bundle: { policies: compiled.policies, schema: compiled.schema },
      });
      expect(report).toMatchObject({ passed: true, defeated: 20 });
    },
  );

  it(
    "is deterministic: two runs give identical verdicts and evidence",
    { timeout: 60_000 },
    async () => {
      const gate = createSecurityGate();
      const first = await gate.run(LEGIT_NORTH_STAR);
      const second = await gate.run(LEGIT_NORTH_STAR);
      expect(verdicts(second)).toEqual(verdicts(first));
    },
  );
});
