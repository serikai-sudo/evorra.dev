import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { PEP_MESSAGES } from "./protocol";
import {
  CHAOS_AUTHZ_BUNDLE,
  chaosPdp,
  chaosRequest,
  pollUntil,
  rejectionGuard,
} from "./test-support/harness";
import type { EnforcementPdp } from "./types";

/**
 * The main thread believes no reply that policy-engine could not have produced, even when it is
 * well-formed: an allow must carry no errors and at least one reason, every reason must be a
 * policy of the bundle the worker was given, and a valid result carries no errors.
 */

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

const INVALID_REPLY_DENY = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.invalidReply }],
};

describe("reply integrity: a well-formed reply outside the engine's invariants is not believed", () => {
  it("turns an allow without reasons, with errors, or with a foreign reason into a deny and replaces the worker", async () => {
    const pdp = await chaosPdp({ authorizeTimeoutMs: 2_000 });
    open.push(pdp);
    for (const command of ["allow-no-reasons", "allow-with-errors", "allow-foreign-reason"]) {
      expect(pdp.authorize(chaosRequest(command), CHAOS_AUTHZ_BUNDLE), command).toEqual(
        INVALID_REPLY_DENY,
      );
      expect(pdp.status().lastFailure, command).toBe("invalid_reply");
      await pdp.whenReady();
      // The ordinary allow names a policy of the bundle and passes.
      expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE)).toEqual({
        decision: "allow",
        reasons: ["chaos"],
        errors: [],
      });
    }
    // With a bundle that lacks the named policy, the very same allow is incoherent.
    expect(pdp.authorize(chaosRequest("allow"), { ...CHAOS_AUTHZ_BUNDLE, policies: {} })).toEqual(
      INVALID_REPLY_DENY,
    );
    expect(pdp.status().respawns).toBe(4);
  });

  it("rejects a validation that is valid and carries errors at the same time", async () => {
    const pdp = await chaosPdp({ authorizeTimeoutMs: 2_000 });
    open.push(pdp);
    expect(pdp.validate({ policies: {}, schema: "other" })).toEqual({
      valid: true,
      errors: [],
      warnings: [],
    });
    expect(pdp.validate({ policies: {}, schema: "contradiction" })).toEqual({
      valid: false,
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.invalidReply }],
      warnings: [],
    });
    expect(pdp.status()).toEqual({
      state: "restarting",
      respawns: 1,
      consecutiveFailures: 1,
      halfOpenAttempts: 0,
      lastFailure: "invalid_reply",
    });
  });

  it("close() while a replacement worker is starting abandons that start and settles once", async () => {
    const pdp = await chaosPdp({ authorizeTimeoutMs: 2_000 });
    expect(pdp.authorize(chaosRequest("crash"), CHAOS_AUTHZ_BUNDLE).decision).toBe("deny");
    expect(pdp.status().state).toBe("restarting");
    const first = pdp.close();
    const second = pdp.close();
    expect(second).toBe(first);
    await first;
    expect(pdp.status().state).toBe("closed");
    await expect(pdp.whenReady()).resolves.toBeUndefined();
    // Nothing revives the PDP afterwards, however long the abandoned start would have taken.
    await pollUntil(() => true);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(pdp.status()).toEqual({
      state: "closed",
      respawns: 1,
      consecutiveFailures: 1,
      halfOpenAttempts: 0,
      lastFailure: "worker_exit",
    });
    expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE).errors[0]?.message).toBe(
      PEP_MESSAGES.closed,
    );
  });
});
