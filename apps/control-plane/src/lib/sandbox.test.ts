import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { createEd25519VerifierFromKeys, verifyPassport, type Verifier } from "@mcpshield/evidence";
import type { CompileProposal, LanguageModel } from "@mcpshield/policy-compiler";
import {
  createSecurityGate,
  type SecurityGate,
  type SecurityReport,
} from "@mcpshield/security-gate";
import {
  canonicalJson,
  cedarLowering,
  contentId,
  liftToIR,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { generateKeyPairSync } from "node:crypto";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import {
  analyzeOnce,
  analyzeRequirement,
  authoredPolicyOf,
  MAX_REMEMBERED,
  MISMATCH_CODE,
  passportBody,
  proofPropertiesFor,
  readPolicy,
  rememberPolicy,
  resetSandbox,
  runStage,
  sandboxKeys,
  samplePolicy,
  stageSnapshot,
  type AuthoredPolicy,
} from "./sandbox";

/**
 * The sandbox pipeline without a database, a worker or a model: the corpus runs once through the
 * real gate and its report is replayed through fake gates, so the wiring is proved once and the
 * bookkeeping many times. Everything else here is a pure function of the IR.
 */

let realReport: SecurityReport;

function fakeGate(report: SecurityReport): SecurityGate & { readonly runs: () => number } {
  let runs = 0;
  return {
    runs: () => runs,
    run: (): Promise<SecurityReport> => {
      runs += 1;
      return Promise.resolve(report);
    },
  };
}

function modelOf(proposal: CompileProposal): LanguageModel {
  return { propose: () => Promise.resolve(proposal) };
}

const PRESENT = {
  kind: "present",
  value: {
    baseUrl: "http://127.0.0.1:8000/v1",
    apiKey: "test-only",
    modelName: "test",
    timeoutMs: 1_000,
    maxResponseBytes: 1_024,
  },
} as const;

/** A proposal whose compiled form differs from the sample's: a different window of hours. */
function variant(to: number): CompileProposal {
  return {
    kind: "policies",
    rules: [
      {
        effect: "permit",
        principalLabels: ["credit_officer"],
        actions: ["invokeTool"],
        resource: { tool: "credit-dossier-read" },
        conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to } },
      },
    ],
  };
}

function policyOf(proposal: CompileProposal, requirement = "A variant."): AuthoredPolicy {
  const lifted = liftToIR(proposal, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    throw new Error(lowered.code);
  }
  return {
    requirement,
    ir: lifted.ir,
    irId: contentId("ir", lifted.ir),
    bundle: lowered.output,
    vocabulary: VOCABULARY,
    proposal,
  };
}

beforeAll(async () => {
  resetSandbox();
  const policy = samplePolicy().data;
  const real = createSecurityGate();
  const capturing: SecurityGate = {
    run: async (target) => {
      realReport = await real.run(target);
      return realReport;
    },
  };
  expect(await runStage(policy.irId, "attacks", { gate: capturing })).toEqual({ kind: "done" });
}, 120_000);

beforeEach(() => {
  resetSandbox();
});

describe("the built-in example", () => {
  it("is the live composition's own proposal, compiled here with nothing attached", () => {
    const sample = samplePolicy();
    expect(sample.source).toBe("fixture");
    const policy = sample.data;
    expect(policy.requirement).toBe(SAMPLE_REQUIREMENT);
    expect(policy.irId).toBe(contentId("ir", policy.ir));
    expect(policy.irId).toMatch(/^ir-[0-9a-f]{32}$/u);
    const lowered = cedarLowering.lower(policy.ir);
    expect(lowered.ok).toBe(true);
    expect(canonicalJson(policy.bundle)).toBe(
      canonicalJson(lowered.ok ? lowered.output : undefined),
    );
    expect(Object.isFrozen(policy)).toBe(true);
    // One object per process: the page and an action must agree on which policy they mean.
    expect(samplePolicy().data).toBe(policy);
  });

  it("is what an unknown policy falls back to, and says that it did", () => {
    const sample = samplePolicy().data;
    expect(readPolicy(undefined)).toMatchObject({
      source: "fixture",
      expired: false,
      policy: { irId: sample.irId },
    });
    expect(readPolicy(sample.irId).expired).toBe(false);
    const unknown = readPolicy(`ir-${"0".repeat(32)}`);
    expect(unknown.source).toBe("fixture");
    expect(unknown.expired).toBe(true);
    expect(unknown.policy.irId).toBe(sample.irId);
  });

  it("carries the plain-English reading of its rules", () => {
    const shown = readPolicy(undefined);
    expect(shown.rules).toBeDefined();
    expect(shown.rules?.length).toBe(SAMPLE_PROPOSAL.kind === "policies" ? 3 : 0);
  });
});

describe("analyzing a rule", () => {
  it("says the deployment has no model, and never falls back to the demo model", async () => {
    expect(await analyzeRequirement("Anything.", { modelConfig: { kind: "absent" } })).toEqual({
      source: "unavailable",
      reason: "model_not_configured",
    });
  });

  it("says the model settings are not valid, for a bad config and for a refused one", async () => {
    expect(await analyzeRequirement("Anything.", { modelConfig: { kind: "invalid" } })).toEqual({
      source: "unavailable",
      reason: "model_misconfigured",
    });
    const result = await analyzeRequirement("Anything.", {
      modelConfig: PRESENT,
      createModel: () => {
        throw new Error("model_invalid_config");
      },
    });
    expect(result).toEqual({ source: "unavailable", reason: "model_misconfigured" });
  });

  it("compiles an accepted proposal into the same policy the example is", async () => {
    const sample = samplePolicy().data;
    const result = await analyzeRequirement(SAMPLE_REQUIREMENT, {
      modelConfig: PRESENT,
      createModel: () => modelOf(SAMPLE_PROPOSAL),
    });
    expect(result.source).toBe("live");
    if (result.source !== "live") {
      return;
    }
    expect(result.data.irId).toBe(sample.irId);
    expect(canonicalJson(result.data.bundle)).toBe(canonicalJson(sample.bundle));
    expect(result.data.requirement).toBe(SAMPLE_REQUIREMENT);
  });

  it("passes a question back as the tester's own outcome", async () => {
    const result = await analyzeRequirement("Something else.", {
      modelConfig: PRESENT,
      createModel: () => modelOf({ kind: "clarification", questions: ["Which branch?"] }),
    });
    expect(result).toEqual({
      source: "declined",
      code: "needs_clarification",
      questions: ["Which branch?"],
    });
  });

  it("declines a proposal outside the vocabulary with codes and no messages", async () => {
    const result = await analyzeRequirement("Read the vault.", {
      modelConfig: PRESENT,
      createModel: () =>
        modelOf({
          kind: "policies",
          rules: [
            {
              effect: "permit",
              actions: ["invokeTool"],
              resource: { tool: "vault-read" },
            },
          ],
        }),
    });
    expect(result.source).toBe("declined");
    if (result.source !== "declined") {
      return;
    }
    expect(result.code).toBe("rejected");
    expect(result.codes).toContain("unknown_reference");
    expect(canonicalJson(result)).not.toContain("vault-read");
  });

  it("calls a model that throws a transient failure, not a misconfiguration", async () => {
    const result = await analyzeRequirement("Anything.", {
      modelConfig: PRESENT,
      createModel: () => ({
        propose: () => Promise.reject(new Error("socket hang up")),
      }),
    });
    expect(result).toEqual({ source: "declined", code: "model_failure" });
    expect(canonicalJson(result)).not.toContain("hang up");
  });

  it("knows the code it uses for a lift that disagrees with its own bundle", () => {
    expect(MISMATCH_CODE).toBe("lowering_mismatch");
  });

  it("runs one analysis at a time and keeps what it compiled", async () => {
    let release = (): void => undefined;
    const held = new Promise<CompileProposal>((resolve) => {
      release = () => {
        // A different policy from the example, so the address it is kept under is its own.
        resolve(variant(17));
      };
    });
    const slow = analyzeOnce("Credit officers may read until 5pm.", {
      modelConfig: PRESENT,
      createModel: () => ({ propose: () => held }),
    });
    expect(
      await analyzeOnce("Anything.", {
        modelConfig: PRESENT,
        createModel: () => modelOf(SAMPLE_PROPOSAL),
      }),
    ).toEqual({ source: "busy" });
    release();
    const result = await slow;
    expect(result.source).toBe("live");
    if (result.source !== "live") {
      return;
    }
    expect(readPolicy(result.data.irId)).toMatchObject({ source: "live", expired: false });
  });

  it("keeps the example when it has to forget an analysed policy", () => {
    const sample = samplePolicy().data;
    const remembered: string[] = [];
    for (let hour = 10; hour <= 10 + MAX_REMEMBERED; hour += 1) {
      const policy = policyOf(variant(hour), `Variant until ${String(hour)}.`);
      rememberPolicy(policy);
      remembered.push(policy.irId);
    }
    expect(readPolicy(sample.irId).expired).toBe(false);
    expect(readPolicy(remembered[remembered.length - 1]).source).toBe("live");
    // One more than the budget went in, so the oldest analysed one is gone — not the example.
    expect(readPolicy(remembered[0]).expired).toBe(true);
  });
});

describe("the policy a live composition is enforcing", () => {
  it("is the same shape every stage takes", () => {
    const sample = samplePolicy().data;
    const policy = authoredPolicyOf({
      evidence: { requirement: sample.requirement, ir: sample.ir, bundle: sample.bundle },
      irId: sample.irId,
    });
    expect(policy.irId).toBe(sample.irId);
    expect(canonicalJson(policy.bundle)).toBe(canonicalJson(sample.bundle));
    expect(policy.vocabulary).toBe(VOCABULARY);
    expect(policy.proposal).toBeUndefined();
  });
});

describe("what the prover is asked", () => {
  it("is one statement per tool and per class, in a fixed order, derived from the IR", () => {
    const ir: SecurityPolicyIR = samplePolicy().data.ir;
    const properties = proofPropertiesFor(ir);
    const tools = ir.resources.filter((resource) => resource.kind === "tool");
    expect(properties.length).toBe(1 + tools.length * 3 + ir.dataClasses.length * 2);
    expect(properties[0]).toEqual({ kind: "no_privilege_escalation" });
    expect(new Set(properties.map((property) => property.kind)).size).toBe(5);
    expect(canonicalJson(proofPropertiesFor(ir))).toBe(canonicalJson(properties));
    const named = properties.flatMap((property) => ("tool" in property ? [property.tool] : []));
    expect(named).toEqual([...named].sort());
  });
});

describe("the stages", () => {
  it("prove the statements over the full lattice, deterministically", async () => {
    const { irId, ir } = samplePolicy().data;
    expect(await runStage(irId, "proof")).toEqual({ kind: "done" });
    const view = stageSnapshot(irId).proof;
    expect(view?.rows.length).toBe(proofPropertiesFor(ir).length);
    expect(view?.irId).toBe(irId);
    for (const row of view?.rows ?? []) {
      expect(["proven", "refuted", "undecided"]).toContain(row.status);
      expect(row.statement.length).toBeGreaterThan(0);
    }
    expect(view?.assumptions.length).toBeGreaterThan(0);
    const first = canonicalJson(view);
    resetSandbox();
    expect(await runStage(samplePolicy().data.irId, "proof")).toEqual({ kind: "done" });
    expect(canonicalJson(stageSnapshot(samplePolicy().data.irId).proof)).toBe(first);
  }, 120_000);

  it("map the 25 domains honestly: nothing is proven outside the built layers", async () => {
    const { irId } = samplePolicy().data;
    expect(await runStage(irId, "coverage")).toEqual({ kind: "done" });
    const view = stageSnapshot(irId).coverage;
    expect(view?.domains.length).toBe(25);
    for (const domain of view?.domains ?? []) {
      if (domain.status === "proven") {
        expect(["01", "02", "03", "04"]).toContain(domain.id);
      }
      if (Number(domain.id) >= 5) {
        expect(domain.status).toBe("not_enforced");
      }
      expect(domain.title.length).toBeGreaterThan(0);
    }
    expect(view?.invariants.length).toBeGreaterThan(0);
    expect(["clear", "blocked"]).toContain(view?.deployGate);
  }, 120_000);

  it("run the corpus and score it with the gate's own rubric", async () => {
    const { irId } = samplePolicy().data;
    const gate = fakeGate(realReport);
    expect(await runStage(irId, "attacks", { gate })).toEqual({ kind: "done" });
    expect(gate.runs()).toBe(1);
    const record = stageSnapshot(irId).attacks;
    expect(record?.irId).toBe(irId);
    expect(record?.score.grade.length).toBeGreaterThan(0);
    expect(record?.report.totalAttacks).toBe(realReport.totalAttacks);
  });

  it("seal a passport with this process's own key, and verify it under that key only", async () => {
    const { irId } = samplePolicy().data;
    const clock = (): Date => new Date("2026-12-04T10:00:00.000Z");
    expect(await runStage(irId, "passport", { gate: fakeGate(realReport), clock })).toEqual({
      kind: "done",
    });
    const view = stageSnapshot(irId).passport;
    expect(view?.sealed).toBe(true);
    if (view === undefined || !view.sealed) {
      return;
    }
    expect(view.irId).toBe(irId);
    expect(view.keyId).toBe(sandboxKeys().signer.keyId);
    expect(view.producedAt).toBe("2026-12-04T10:00:00.000Z");
    expect(view.valid).toBe(true);
    expect(view.failures).toEqual([]);
    expect(view.digests.length).toBeGreaterThan(4);
    expect(view.digests.map((digest) => digest.section)).toEqual(
      [...view.digests.map((digest) => digest.section)].sort(),
    );

    const body = passportBody(irId);
    expect(typeof body).toBe("string");
    const parsed: unknown = JSON.parse(body ?? "{}");
    expect(parsed).toMatchObject({ version: "passport-v2", irId });
    // Nothing is deployed from here, so nothing is attested.
    expect(parsed).toMatchObject({ attestations: {} });

    const other = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const foreign = createEd25519VerifierFromKeys({ publicKey: other.publicKey });
    expect(foreign.ok).toBe(true);
    const verifier: Verifier | undefined = foreign.ok ? foreign.verifier : undefined;
    if (verifier === undefined) {
      return;
    }
    const report = verifyPassport(parsed, { verifier });
    expect(report.valid).toBe(false);
    expect(report.failures.map((failure) => failure.code)).toContain("bad_signature");
  }, 120_000);

  it("report a refused seal as the result it is, and keep no document", async () => {
    const { irId } = samplePolicy().data;
    const failed: SecurityReport = { ...realReport, passed: false };
    expect(await runStage(irId, "passport", { gate: fakeGate(failed) })).toEqual({ kind: "done" });
    expect(stageSnapshot(irId).passport).toEqual({ sealed: false, code: "not_provable" });
    expect(passportBody(irId)).toBeUndefined();
  }, 120_000);

  it("refuse a policy this process no longer holds", async () => {
    expect(await runStage(`ir-${"1".repeat(32)}`, "proof")).toEqual({ kind: "expired" });
  });

  it("run one at a time, and never leak the reason a stage threw", async () => {
    const { irId } = samplePolicy().data;
    let release = (): void => undefined;
    const held = new Promise<SecurityReport>((resolve) => {
      release = () => {
        resolve(realReport);
      };
    });
    const first = runStage(irId, "attacks", { gate: { run: () => held } });
    expect(await runStage(irId, "proof")).toEqual({ kind: "busy" });
    release();
    expect(await first).toEqual({ kind: "done" });

    resetSandbox();
    const outcome = await runStage(samplePolicy().data.irId, "attacks", {
      gate: {
        run: () => {
          throw new Error("the gate exploded at 0x41");
        },
      },
    });
    expect(outcome).toEqual({ kind: "failed", code: "score_failed" });
    expect(canonicalJson(outcome)).not.toContain("0x41");
  });

  it("show no rule text, no Cedar text and no requirement in a view", async () => {
    const { irId } = samplePolicy().data;
    expect(await runStage(irId, "proof")).toEqual({ kind: "done" });
    expect(await runStage(irId, "coverage")).toEqual({ kind: "done" });
    const snapshot = stageSnapshot(irId);
    const serialised = `${canonicalJson(snapshot.proof)}${canonicalJson(snapshot.coverage)}`;
    expect(serialised).not.toContain("Credit officers may read");
    expect(serialised).not.toContain("permit(");
    expect(serialised).not.toContain("forbid(");
    expect(serialised).not.toContain("banking secrecy");
  }, 120_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));
