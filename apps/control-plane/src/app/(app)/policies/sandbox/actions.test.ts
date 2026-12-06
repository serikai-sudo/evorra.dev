import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { describe, expect, it } from "vitest";

import { resetSandbox, samplePolicy, stageSnapshot } from "@/lib/sandbox";

import { analyzePolicy, computeStage } from "./actions";

/**
 * The actions are called with no request context, so `cookies()` throws and the session reader
 * finds nothing. Both must refuse at once: a caller with no session must not reach the model or
 * start a stage, and must learn nothing from the answer.
 */

describe("the sandbox actions", () => {
  it("refuse a caller they cannot identify, and run no pipeline", async () => {
    resetSandbox();
    const policy = samplePolicy().data.irId;

    const rule = new FormData();
    rule.set("requirement", "Credit officers may read the dossiers of their own branch.");
    const stage = new FormData();
    stage.set("stage", "proof");
    stage.set("policy", policy);

    const started = Date.now();
    expect(await analyzePolicy({ status: "idle" }, rule)).toEqual({ status: "forbidden" });
    expect(await computeStage({ status: "idle" }, stage)).toEqual({ status: "forbidden" });
    // No model call, no corpus, no prover: a refusal is immediate.
    expect(Date.now() - started).toBeLessThan(5_000);

    const snapshot = stageSnapshot(policy);
    expect(snapshot.proof).toBeUndefined();
    expect(snapshot.attacks).toBeUndefined();
    expect(snapshot.coverage).toBeUndefined();
    expect(snapshot.passport).toBeUndefined();
    expect(snapshot.running).toBeUndefined();
  }, 30_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));
