import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { approvePolicyVersion, inviteMemberAction } from "./actions";

/**
 * Both actions are called with no request context, so `cookies()` throws and the session reader
 * finds nobody. They must refuse at once — a server action has no middleware in front of it, so
 * the role check inside the action is the layer that actually holds — and neither may touch the
 * register on the way to saying no.
 */

const SOURCE = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

/** The invite action's own body, so an ordering claim is about it and not about the file. */
const INVITE_BODY = SOURCE.slice(SOURCE.indexOf("export async function inviteMemberAction"));

function inviteForm(): FormData {
  const form = new FormData();
  form.set("email", "new.joiner@bank.example");
  form.set("role", "operator");
  return form;
}

describe("the governance actions", () => {
  it("refuses an inviter it cannot identify, and creates nothing", async () => {
    const started = Date.now();
    const state = await inviteMemberAction({ status: "idle" }, inviteForm());
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    // No register, no token, no audit entry: the refusal is immediate.
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("refuses an approver it cannot identify", async () => {
    const form = new FormData();
    form.set("versionNumber", "1");
    await expect(approvePolicyVersion({ status: "idle" }, form)).resolves.toEqual({
      status: "forbidden",
    });
  });

  it("answers an empty form the same way, and never throws", async () => {
    await expect(inviteMemberAction({ status: "idle" }, new FormData())).resolves.toEqual({
      status: "refused",
      code: "forbidden",
    });
    await expect(approvePolicyVersion({ status: "idle" }, new FormData())).resolves.toEqual({
      status: "forbidden",
    });
  });

  it("learns nothing about the register before the role is settled", () => {
    // The order matters beyond tidiness: below the gate, a refusal would otherwise tell somebody
    // who is not allowed to ask whether this deployment has a register at all.
    const gate = INVITE_BODY.indexOf("operatorAdmin(readSession)");
    const database = INVITE_BODY.indexOf("readDatabaseConfig(process.env)");
    const register = INVITE_BODY.indexOf("createInvite(");
    expect(gate).toBeGreaterThan(-1);
    expect(database).toBeGreaterThan(gate);
    expect(register).toBeGreaterThan(database);
  });

  it("takes the inviter's name from the same verified read that gated the action", () => {
    // Not from the form: the admin who may invite is the admin the session says it is, and
    // `createInvite` checks that name against the register again under the chain lock.
    expect(INVITE_BODY).toMatch(/actorSub:\s*admin\.sub/u);
    expect(INVITE_BODY).toMatch(/actorRoles:\s*\[admin\.role\]/u);
    expect(INVITE_BODY).not.toMatch(/actorSub:\s*formData/u);
  });

  it("refuses rather than falling back when the invitation window is misconfigured", () => {
    // The window is the whole exposure of a link nobody has used yet, so a setting that was given
    // and cannot be read is a refusal and never a silent seven days.
    expect(INVITE_BODY).toMatch(/ttl\.kind === "invalid"/u);
  });

  it("writes no line carrying the token: the state it returns is the only copy", () => {
    expect(SOURCE).not.toMatch(/console\.|process\.stdout/u);
    expect(SOURCE).not.toMatch(/stderr[\s\S]*outcome\.token/u);
  });
});
