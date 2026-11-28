import { afterEach, describe, expect, it } from "vitest";

import { PEP_MESSAGES } from "./protocol";
import { CHAOS_AUTHZ_BUNDLE, chaosPdp, chaosRequest, pollUntil } from "./test-support/harness";
import type { EnforcementPdp } from "./types";

const open: EnforcementPdp[] = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((pdp) => pdp.close()));
});

async function pdpWith(authorizeTimeoutMs: number): Promise<EnforcementPdp> {
  const pdp = await chaosPdp({ authorizeTimeoutMs });
  open.push(pdp);
  return pdp;
}

const DEADLINE_DENY = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.deadline }],
};

describe("deadline: a worker that does not answer in time costs one deny and its life", () => {
  it("denies a hung worker at the deadline with the fixed reason and marks the failure", async () => {
    const pdp = await pdpWith(200);
    const started = performance.now();
    const decision = pdp.authorize(chaosRequest("hang"), CHAOS_AUTHZ_BUNDLE);
    const elapsed = performance.now() - started;
    expect(decision).toEqual(DEADLINE_DENY);
    expect(elapsed).toBeGreaterThanOrEqual(195);
    // The interval also holds the synchronous start of the replacement worker inside `fail()`.
    expect(elapsed).toBeLessThan(200 + 500);
    expect(pdp.status()).toEqual({
      state: "restarting",
      respawns: 1,
      consecutiveFailures: 1,
      halfOpenAttempts: 0,
      lastFailure: "deadline",
    });
  });

  it("leaves an answer inside the deadline untouched", async () => {
    const pdp = await pdpWith(1_000);
    expect(pdp.authorize(chaosRequest("slow:50"), CHAOS_AUTHZ_BUNDLE)).toEqual({
      decision: "allow",
      reasons: ["chaos"],
      errors: [],
    });
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 0,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
    });
  });

  it("denies an answer that arrives after the deadline, however small the overshoot", async () => {
    const pdp = await pdpWith(100);
    expect(pdp.authorize(chaosRequest("slow:300"), CHAOS_AUTHZ_BUNDLE)).toEqual(DEADLINE_DENY);
    expect(pdp.status().lastFailure).toBe("deadline");
    // The late reply of the terminated worker never reaches a later call.
    await pdp.whenReady();
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE).decision).toBe("allow");
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 1,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
      lastFailure: "deadline",
    });
  });

  it("answers deny while the replacement worker starts, then serves again", async () => {
    const pdp = await pdpWith(100);
    pdp.authorize(chaosRequest("hang"), CHAOS_AUTHZ_BUNDLE);
    expect(pdp.status().state).toBe("restarting");
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual({
      decision: "deny",
      reasons: [],
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.restarting }],
    });
    expect(pdp.validate({ policies: {}, schema: "other" }).valid).toBe(false);
    await pdp.whenReady();
    await pollUntil(() => pdp.status().state === "ready");
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE).decision).toBe("allow");
    expect(pdp.validate({ policies: {}, schema: "other" }).valid).toBe(true);
  });
});
