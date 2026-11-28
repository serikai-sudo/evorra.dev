import { copyFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { createEnforcementPdp } from "./enforcement-pdp";
import { PEP_MESSAGES } from "./protocol";
import {
  CHAOS_AUTHZ_BUNDLE,
  CHAOS_BUNDLE,
  chaosPdp,
  chaosRequest,
  pollUntil,
  rejectionGuard,
} from "./test-support/harness";
import { workerPaths } from "./test-support/workers";
import type { EnforcementPdp } from "./types";

/**
 * Half-open recovery out of `broken`. The probe is the respawn itself — the worker has to load
 * its engine and validate the init bundle — so no decision of a caller is interpreted as a
 * symptom. The cooldown floor is 5 s, so these tests wait real time rather than mock it: the
 * timer is the behaviour under test.
 */

const COOLDOWN_MS = 5_000;

const guard = rejectionGuard();
const open: EnforcementPdp[] = [];
const scratch: string[] = [];
let copies = 0;

beforeAll(() => {
  guard.install();
});

afterEach(async () => {
  await Promise.all(open.splice(0).map((pdp) => pdp.close()));
  for (const file of scratch.splice(0)) {
    rmSync(file, { force: true });
  }
});

afterAll(() => {
  expect(guard.uninstall()).toBe(0);
});

const ALLOW = { decision: "allow", reasons: ["chaos"], errors: [] };
const EXIT_DENY = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.workerExit }],
};
const BROKEN_DENY = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.broken }],
};

function track(pdp: EnforcementPdp): EnforcementPdp {
  open.push(pdp);
  return pdp;
}

/** Drives a fresh PDP to `broken` by crashing its worker `budget` times in a row. */
async function broken(budget = 2, workerPath?: string): Promise<EnforcementPdp> {
  const pdp = track(
    await (workerPath === undefined
      ? chaosPdp({
          authorizeTimeoutMs: 2_000,
          maxConsecutiveFailures: budget,
          recoveryCooldownMs: COOLDOWN_MS,
        })
      : createEnforcementPdp({
          bundle: CHAOS_BUNDLE,
          workerPath,
          authorizeTimeoutMs: 2_000,
          maxConsecutiveFailures: budget,
          recoveryCooldownMs: COOLDOWN_MS,
        })),
  );
  for (let attempt = 1; attempt < budget; attempt += 1) {
    expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
    await pdp.whenReady();
  }
  expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
  expect(pdp.status().state).toBe("broken");
  return pdp;
}

/**
 * A private copy of the chaos worker, so a test can make the next spawn fail by deleting it. The
 * copy stays in the bundle's own directory: its externals resolve from `packages/pep/node_modules`
 * and a copy anywhere else would fail to start for the wrong reason.
 */
function disposableWorker(): { readonly path: string; readonly remove: () => void } {
  const original = workerPaths().chaos;
  copies += 1;
  const path = join(dirname(original), `chaos-half-open-${String(copies)}.mjs`);
  copyFileSync(original, path);
  scratch.push(path);
  return {
    path,
    remove: (): void => {
      rmSync(path, { force: true });
    },
  };
}

describe("half-open: broken recovers after a cooldown, one respawn at a time", () => {
  it("attempts one respawn after the cooldown and serves calls again, without refunding the budget", async () => {
    const pdp = await broken(2);
    const { nextProbeAt, ...before } = pdp.status();
    expect(before).toEqual({
      state: "broken",
      respawns: 1,
      consecutiveFailures: 2,
      lastFailure: "worker_exit",
      halfOpenAttempts: 0,
    });
    expect(nextProbeAt).toBeGreaterThan(Date.now());
    // While broken the PDP answers deny and stays alive.
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(BROKEN_DENY);

    await pollUntil(() => pdp.status().state !== "broken", 20_000);
    await pdp.whenReady();

    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 2,
      // The respawn proves the engine loads; it does not pay back the failures. The next one
      // returns the PDP to `broken`, and only an answer a worker serves clears the count.
      consecutiveFailures: 2,
      lastFailure: "worker_exit",
      halfOpenAttempts: 1,
    });
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    expect(pdp.status().consecutiveFailures).toBe(0);
    expect(pdp.status().halfOpenAttempts).toBe(1);
  });

  it("returns to broken on the first failure after recovery and arms the next cooldown", async () => {
    const pdp = await broken(2);
    await pollUntil(() => pdp.status().state === "ready", 20_000);

    // One failure is enough now: the budget was never refunded.
    expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
    const { nextProbeAt, ...afterRelapse } = pdp.status();
    expect(afterRelapse).toEqual({
      state: "broken",
      respawns: 2,
      consecutiveFailures: 3,
      lastFailure: "worker_exit",
      halfOpenAttempts: 1,
    });
    expect(typeof nextProbeAt).toBe("number");
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(BROKEN_DENY);
  });

  it("a recovery whose worker cannot start goes back to broken and counts the attempt", async () => {
    const worker = disposableWorker();
    const pdp = await broken(2, worker.path);
    worker.remove();

    await pollUntil(() => pdp.status().halfOpenAttempts === 1, 20_000);
    await pollUntil(() => pdp.status().state === "broken", 20_000);
    const after = pdp.status();
    expect(after.state).toBe("broken");
    expect(after.halfOpenAttempts).toBe(1);
    expect(after.lastFailure).toBe("startup_failed");
    // A second cooldown is armed: a transient shortage must not be terminal.
    expect(after.nextProbeAt).toBeGreaterThan(Date.now());
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(BROKEN_DENY);
  });

  it("answers a call during the recovery attempt exactly as it answers one while broken", async () => {
    const pdp = await broken(2);
    const whileBroken = pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE);
    const brokenValidation = pdp.validate(CHAOS_BUNDLE);

    await pollUntil(() => pdp.status().state === "half_open", 20_000);
    const whileHalfOpen = pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE);
    expect(JSON.stringify(whileHalfOpen)).toBe(JSON.stringify(whileBroken));
    expect(JSON.stringify(pdp.validate(CHAOS_BUNDLE))).toBe(JSON.stringify(brokenValidation));
    expect(whileHalfOpen.errors[0]?.message).toBe(PEP_MESSAGES.broken);
  });

  it("close during the cooldown cancels the attempt and keeps the process free of timers", async () => {
    const pdp = await broken(2);
    expect(typeof pdp.status().nextProbeAt).toBe("number");

    await pdp.close();
    expect(pdp.status()).toEqual({
      state: "closed",
      respawns: 1,
      consecutiveFailures: 2,
      lastFailure: "worker_exit",
      halfOpenAttempts: 0,
    });

    // Well past the cooldown: no attempt was made and the PDP stays closed.
    await new Promise((resolve) => setTimeout(resolve, COOLDOWN_MS + 1_000));
    expect(pdp.status()).toEqual({
      state: "closed",
      respawns: 1,
      consecutiveFailures: 2,
      lastFailure: "worker_exit",
      halfOpenAttempts: 0,
    });
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE).errors[0]?.message).toBe(
      PEP_MESSAGES.closed,
    );
    await pdp.close();
  });

  it("whenReady waits out the recovery attempt instead of resolving into a half-open PDP", async () => {
    const pdp = await broken(2);
    await pollUntil(() => pdp.status().state === "half_open", 20_000);

    await pdp.whenReady();
    expect(pdp.status().state).toBe("ready");
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
  });
});
