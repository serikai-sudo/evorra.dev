import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { approvePolicyVersion } from "./actions";

/**
 * The action is called with no request context, so `cookies()` throws and the session reader finds
 * nobody. It must refuse at once — a server action has no middleware in front of it, so the role
 * check inside the action is the layer that actually holds — and must not touch the register on
 * the way to saying no.
 *
 * Inviting somebody used to be the second action in this file; its cases now live beside the
 * screen that holds it, in `../team/actions.test.ts`.
 */

const SOURCE = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

describe("the governance action", () => {
  it("refuses an approver it cannot identify", async () => {
    const started = Date.now();
    const form = new FormData();
    form.set("versionNumber", "1");
    await expect(approvePolicyVersion({ status: "idle" }, form)).resolves.toEqual({
      status: "forbidden",
    });
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it("answers an empty form the same way, and never throws", async () => {
    await expect(approvePolicyVersion({ status: "idle" }, new FormData())).resolves.toEqual({
      status: "forbidden",
    });
  });

  it("no longer carries the invitation half", () => {
    // Pinned so the two cannot quietly come back together: the screen that invites is admin-only
    // as a whole, and this one is an operator's.
    expect(SOURCE).not.toMatch(/createInvite|inviteMemberAction|revokeInvite|deactivateMember/u);
  });

  it("writes no line of its own", () => {
    expect(SOURCE).not.toMatch(/console\.|process\.stdout/u);
  });
});
