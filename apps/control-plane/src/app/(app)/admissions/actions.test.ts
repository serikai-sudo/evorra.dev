import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { manualApproveAction, manualDeclineAction, runOrchestrateAction } from "./actions";

/**
 * The three actions called with no request context: `cookies()` throws, the session reader finds
 * nobody, and each must refuse at once without reaching the register. A Server Action has no
 * middleware in front of it, so this check inside the action is the layer that holds.
 */

const SOURCE = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

function bodyOf(name: string): string {
  const start = SOURCE.search(new RegExp(`(export )?async function ${name}\\b`, "u"));
  expect(start, name).toBeGreaterThan(-1);
  const rest = SOURCE.slice(start + 1);
  const next = rest.search(/\n(export )?async function /u);
  return next === -1 ? rest : rest.slice(0, next);
}

function form(): FormData {
  const data = new FormData();
  data.set("applicationId", "app_AAAAAAAAAAAAAAAAAAAAAA");
  data.set("note", "verified by phone");
  return data;
}

describe("the admissions actions", () => {
  it("refuses a re-run it cannot identify, and runs nothing", async () => {
    const started = Date.now();
    const state = await runOrchestrateAction({ status: "idle" }, form());
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    expect(Object.isFrozen(state)).toBe(true);
    // No Cedar load, no register: the refusal is immediate.
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it.each([
    ["approval", manualApproveAction],
    ["decline", manualDeclineAction],
  ])("refuses a manual %s it cannot identify, and decides nothing", async (_name, action) => {
    const state = await action({ status: "idle" }, form());
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("asks the gate first, then the configuration, then the writer", () => {
    const run = bodyOf("runOrchestrateAction");
    const gate = run.indexOf("admissionReviewer(readSession");
    const config = run.indexOf("readDatabaseConfig(process.env)");
    const orchestrate = run.indexOf(".orchestrate(");
    expect(gate).toBeGreaterThan(-1);
    expect(gate).toBeLessThan(config);
    expect(config).toBeLessThan(orchestrate);

    const decide = bodyOf("decide");
    const admin = decide.indexOf("admissionAdmin(readSession");
    const database = decide.indexOf("readDatabaseConfig(process.env)");
    const write = decide.indexOf("recordManualDecision(");
    expect(admin).toBeGreaterThan(-1);
    expect(admin).toBeLessThan(database);
    expect(database).toBeLessThan(write);
  });

  it("provisions through the pipeline's door after a policy approval, on the same handle", () => {
    const run = bodyOf("runOrchestrateAction");
    const orchestrate = run.indexOf(".orchestrate(");
    const approved = run.indexOf('result.outcome === "auto_approve"');
    expect(orchestrate).toBeGreaterThan(-1);
    expect(approved).toBeGreaterThan(orchestrate);
    expect(run).toMatch(/await provisionApproved\(db, applicationId\)/u);
    expect(run).toMatch(/const db = admissionDatabase\(database\.value\);/u);
    expect(bodyOf("provisionApproved")).toMatch(
      /autoProvisionWorkspace\(\{ db, clock: Date\.now \}, \{ applicationId \}\)/u,
    );
    // Never the human door from here: the pipeline signs its own approvals.
    expect(SOURCE).not.toMatch(/provisionWorkspace\(/u);
  });

  it("finishes a decided application whose workspace never came, on the orchestrator's refusal", () => {
    const run = bodyOf("runOrchestrateAction");
    expect(run).toMatch(
      /result\.code === "application_not_collecting"\s*\?\s*await finishStraggler\(db, applicationId\)/u,
    );
    expect(bodyOf("finishStraggler")).toMatch(/autoProvisionWorkspace\(/u);
  });

  it("says a provisioning that did not land, rather than reporting success", () => {
    expect(bodyOf("provisionApproved")).toMatch(
      /status: "unprovisioned", code: provisioned\.code/u,
    );
    expect(bodyOf("finishStraggler")).toMatch(/status: "unprovisioned", code: provisioned\.code/u);
  });

  it("takes the actor from the verified session, never from the form", () => {
    const decide = bodyOf("decide");
    expect(decide).toMatch(/actorSub: admin\.sub/u);
    expect(decide).toMatch(/actorRoles: admin\.roles/u);
    expect(SOURCE).not.toMatch(/formData\.get\("actor/u);
  });

  it("writes through the admission handle only", () => {
    expect(SOURCE).toMatch(/admissionDatabase\(database\.value\)/u);
    expect(SOURCE).not.toMatch(/sharedDatabase\(/u);
  });
});
