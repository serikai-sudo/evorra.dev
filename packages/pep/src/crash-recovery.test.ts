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

const guard = rejectionGuard();
const open: EnforcementPdp[] = [];

beforeAll(() => {
  guard.install();
});

afterEach(async () => {
  await Promise.all(open.splice(0).map((pdp) => pdp.close()));
});

afterAll(() => {
  expect(guard.uninstall()).toBe(0);
});

async function pdpWith(
  overrides: { authorizeTimeoutMs?: number; maxConsecutiveFailures?: number } = {},
): Promise<EnforcementPdp> {
  const pdp = await chaosPdp({ authorizeTimeoutMs: 2_000, ...overrides });
  open.push(pdp);
  return pdp;
}

const ALLOW = { decision: "allow", reasons: ["chaos"], errors: [] };
const EXIT_DENY = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.workerExit }],
};

describe("crash-recovery: a worker crash is one deny and a respawn, never a dead process", () => {
  it("a worker that exits mid-decision is denied at once, replaced, and the next call is served", async () => {
    const pdp = await pdpWith();
    const started = performance.now();
    expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
    // Detected through the worker's exit hook on the shared cell, not by waiting for the deadline.
    expect(performance.now() - started).toBeLessThan(1_000);
    expect(pdp.status()).toEqual({
      state: "restarting",
      respawns: 1,
      consecutiveFailures: 1,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 1,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
  });

  it("an uncaught exception in the worker is handled the same way", async () => {
    const pdp = await pdpWith();
    expect(pdp.authorize(chaosRequest("throw-uncaught"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
    expect(pdp.status().state).toBe("restarting");
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    expect(pdp.status().respawns).toBe(1);
  });

  it("a poisoned Cedar instance (trap) yields the engine's own deny and a fresh worker", async () => {
    const pdp = await pdpWith();
    const decision = pdp.authorize(chaosRequest("poison"), CHAOS_AUTHZ_BUNDLE);
    expect(decision.decision).toBe("deny");
    expect(decision.errors[0]?.code).toBe("engine_error");
    expect(decision.errors[0]?.message).toContain("trapped");
    expect(pdp.status()).toEqual({
      state: "restarting",
      respawns: 1,
      consecutiveFailures: 1,
      halfOpenAttempts: 0,
      lastFailure: "poisoned",
    });
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    // A poisoned flag can never carry an allow out.
    const forced = pdp.authorize(chaosRequest("poison-allow"), CHAOS_AUTHZ_BUNDLE);
    expect(forced.decision).toBe("deny");
    expect(forced.errors[0]?.message).toBe(PEP_MESSAGES.invalidReply);
    expect(pdp.status().lastFailure).toBe("poisoned");
  });

  it("a reply outside the protocol is a deny and the worker is not trusted further", async () => {
    const pdp = await pdpWith();
    const INVALID_DENY = {
      decision: "deny",
      reasons: [],
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.invalidReply }],
    };
    expect(pdp.authorize(chaosRequest("garbage"), CHAOS_AUTHZ_BUNDLE)).toEqual(INVALID_DENY);
    expect(pdp.status().lastFailure).toBe("invalid_reply");
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("garbage-seq"), CHAOS_AUTHZ_BUNDLE)).toEqual(INVALID_DENY);
    expect(pdp.status()).toEqual({
      state: "restarting",
      respawns: 2,
      consecutiveFailures: 2,
      halfOpenAttempts: 0,
      lastFailure: "invalid_reply",
    });
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
  });

  it("a worker that dies between calls is noticed by its exit event; calls deny until the replacement is ready", async () => {
    const pdp = await pdpWith();
    expect(pdp.authorize(chaosRequest("allow-then-exit"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    await pollUntil(() => pdp.status().state !== "ready");
    expect(pdp.status().lastFailure).toBe("worker_exit");
    if (pdp.status().state === "restarting") {
      const denied = pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE);
      expect(denied.decision).toBe("deny");
      expect(denied.errors[0]?.message).toBe(PEP_MESSAGES.restarting);
    }
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
    expect(pdp.status().respawns).toBe(1);
  });

  it("stops respawning after the consecutive-failure budget and stays broken, alive and observable", async () => {
    const pdp = await pdpWith({ maxConsecutiveFailures: 3 });
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
      expect(pdp.status().consecutiveFailures).toBe(attempt);
      await pdp.whenReady();
      expect(pdp.status().state).toBe("ready");
    }
    expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
    const { nextProbeAt, ...brokenStatus } = pdp.status();
    expect(typeof nextProbeAt).toBe("number");
    expect(brokenStatus).toEqual({
      state: "broken",
      respawns: 2,
      consecutiveFailures: 3,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
    await pdp.whenReady();
    const BROKEN_DENY = {
      decision: "deny",
      reasons: [],
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.broken }],
    };
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(BROKEN_DENY);
    expect(pdp.validate(CHAOS_BUNDLE)).toEqual({
      valid: false,
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.broken }],
      warnings: [],
    });
    expect(pdp.status().state).toBe("broken");

    // A served call resets the budget: alternating crash and success never breaks the PDP.
    const resilient = await pdpWith({ maxConsecutiveFailures: 2 });
    for (let round = 0; round < 4; round += 1) {
      expect(resilient.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE)).toEqual(EXIT_DENY);
      await resilient.whenReady();
      expect(resilient.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual(ALLOW);
      expect(resilient.status().consecutiveFailures).toBe(0);
    }
    expect(resilient.status()).toEqual({
      state: "ready",
      respawns: 4,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
  });

  it("a worker that fails to start is a creation failure, never a hang or an exception elsewhere", async () => {
    const chaos = workerPaths().chaos;
    await expect(
      createEnforcementPdp({ bundle: { policies: {}, schema: "init-fail" }, workerPath: chaos }),
    ).rejects.toMatchObject({ code: "worker_unavailable" });
    await expect(
      createEnforcementPdp({ bundle: { policies: {}, schema: "init-crash" }, workerPath: chaos }),
    ).rejects.toMatchObject({ code: "worker_unavailable" });
    const started = performance.now();
    await expect(
      createEnforcementPdp({
        bundle: { policies: {}, schema: "init-hang" },
        workerPath: chaos,
        startupTimeoutMs: 1_000,
      }),
    ).rejects.toMatchObject({ code: "worker_unavailable" });
    expect(performance.now() - started).toBeGreaterThanOrEqual(950);
    expect(performance.now() - started).toBeLessThan(5_000);
  });
});
