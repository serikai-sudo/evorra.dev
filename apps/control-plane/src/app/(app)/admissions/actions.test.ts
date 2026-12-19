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
    const orchestrate = run.indexOf("runAdmissionPipeline(");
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

  it("runs the shared pipeline on the admission handle, never the human door", () => {
    const run = bodyOf("runOrchestrateAction");
    expect(run).toMatch(
      /runAdmissionPipeline\(\s*\{ db: admissionDatabase\(database\.value\), platformId: platform\.value \},\s*applicationId,\s*\)/u,
    );
    // Never the human door from here: the pipeline signs its own approvals.
    expect(SOURCE).not.toMatch(/provisionWorkspace\(/u);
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
