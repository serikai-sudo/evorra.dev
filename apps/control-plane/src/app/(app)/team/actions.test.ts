import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import {
  approveRoleChangeAction,
  cancelRoleChangeAction,
  deactivateMemberAction,
  inviteMemberAction,
  proposeRoleChangeAction,
  revokeInviteAction,
} from "./actions";

/**
 * All six actions are called with no request context, so `cookies()` throws and the session
 * reader finds nobody. Each must refuse at once — a server action has no middleware in front of
 * it, so the role check inside the action is the layer that actually holds — and none may touch
 * the register on the way to saying no.
 *
 * The ordering claims are made against each action's own body rather than the file, so a pin says
 * something about the action it names.
 */

const SOURCE = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

function bodyOf(name: string): string {
  const start = SOURCE.indexOf(`export async function ${name}`);
  expect(start, name).toBeGreaterThan(-1);
  const rest = SOURCE.slice(start + 1);
  const next = rest.indexOf("\nexport async function ");
  return next === -1 ? rest : rest.slice(0, next);
}

const INVITE = bodyOf("inviteMemberAction");
const REVOKE = bodyOf("revokeInviteAction");
const DEACTIVATE = bodyOf("deactivateMemberAction");
const PROPOSE = bodyOf("proposeRoleChangeAction");
const APPROVE = bodyOf("approveRoleChangeAction");
const CANCEL = bodyOf("cancelRoleChangeAction");

function inviteForm(): FormData {
  const form = new FormData();
  form.set("email", "new.joiner@bank.example");
  form.set("role", "operator");
  return form;
}

describe("the team actions", () => {
  it("refuses an inviter it cannot identify, and creates nothing", async () => {
    const started = Date.now();
    const state = await inviteMemberAction({ status: "idle" }, inviteForm());
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    // No register, no token, no audit entry: the refusal is immediate.
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("refuses a withdrawal it cannot identify, and changes nothing", async () => {
    const form = new FormData();
    form.set("inviteId", "inv_AAAAAAAAAAAAAAAAAAAAAA");
    const state = await revokeInviteAction({ status: "idle" }, form);
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("refuses a deactivation it cannot identify, and changes nothing", async () => {
    const form = new FormData();
    form.set("sub", "somebody@bank.example");
    const state = await deactivateMemberAction({ status: "idle" }, form);
    expect(state).toEqual({ status: "refused", code: "forbidden" });
    expect(Object.isFrozen(state)).toBe(true);
  });

  it("refuses a role change it cannot identify, and moves nobody's roles", async () => {
    const proposing = new FormData();
    proposing.set("subjectSub", "member@bank.example");
    proposing.set("change", "grant");
    const proposed = await proposeRoleChangeAction({ status: "idle" }, proposing);
    expect(proposed).toEqual({ status: "refused", code: "forbidden" });
    expect(Object.isFrozen(proposed)).toBe(true);

    const deciding = new FormData();
    deciding.set("proposalId", "rc_AAAAAAAAAAAAAAAAAAAAAA");
    for (const act of [approveRoleChangeAction, cancelRoleChangeAction]) {
      const state = await act({ status: "idle" }, deciding);
      expect(state).toEqual({ status: "refused", code: "forbidden" });
      expect(Object.isFrozen(state)).toBe(true);
    }
  });

  it("answers an empty form the same way, and never throws", async () => {
    for (const act of [
      inviteMemberAction,
      revokeInviteAction,
      deactivateMemberAction,
      proposeRoleChangeAction,
      approveRoleChangeAction,
      cancelRoleChangeAction,
    ]) {
      await expect(act({ status: "idle" }, new FormData())).resolves.toMatchObject({
        status: "refused",
        code: "forbidden",
      });
    }
  });

  it("learns nothing about the register before the role is settled", () => {
    // The order matters beyond tidiness: below the gate, a refusal would otherwise tell somebody
    // who is not allowed to ask whether this deployment has a register at all.
    for (const [name, body, writer] of [
      ["invite", INVITE, "createInvite("],
      ["revoke", REVOKE, "revokeInvite("],
      ["deactivate", DEACTIVATE, "deactivateMember("],
      ["propose", PROPOSE, "proposeRoleChange("],
      ["approve", APPROVE, "approveRoleChange("],
      ["cancel", CANCEL, "cancelRoleChange("],
    ] as const) {
      const gate = body.indexOf("operatorAdmin(readSession)");
      const database = body.indexOf("readDatabaseConfig(process.env)");
      const register = body.indexOf(writer);
      expect(gate, name).toBeGreaterThan(-1);
      expect(database, name).toBeGreaterThan(gate);
      expect(register, name).toBeGreaterThan(database);
    }
  });

  it("takes the actor's name from the same verified read that gated the action", () => {
    // Not from the form: the admin who may act is the admin the session says it is, and both
    // writers check that name against the register again under the chain lock.
    expect(INVITE).toMatch(/actorSub:\s*admin\.sub/u);
    expect(INVITE).toMatch(/actorRoles:\s*\[admin\.role\]/u);
    expect(DEACTIVATE).toMatch(/actorSub:\s*admin\.sub/u);
    expect(DEACTIVATE).toMatch(/actorRoles:\s*\[admin\.role\]/u);
    expect(REVOKE).toMatch(/actorRoles:\s*\[admin\.role\]/u);
    // The three role-change acts above all: four eyes on this path is exactly the fact that a
    // form cannot name a different approver than the one the gate verified.
    for (const body of [PROPOSE, APPROVE, CANCEL]) {
      expect(body).toMatch(/actorSub:\s*admin\.sub/u);
      expect(body).toMatch(/actorRoles:\s*\[admin\.role\]/u);
    }
    for (const body of [INVITE, REVOKE, DEACTIVATE, PROPOSE, APPROVE, CANCEL]) {
      expect(body).not.toMatch(/actorSub:\s*formData/u);
      expect(body).not.toMatch(/actorRoles:\s*formData/u);
    }
  });

  it("names what was pressed from the form, and only that", () => {
    // The form says which row and which direction; it never says who is pressing, and it never
    // says which roles to install — the writer computes those from the subject's locked row.
    expect(PROPOSE).toMatch(/subjectSub:\s*formData\.get\("subjectSub"\)/u);
    expect(PROPOSE).toMatch(/change:\s*formData\.get\("change"\)/u);
    expect(PROPOSE).toMatch(/remaining:\s*formData\.get\("remaining"\)/u);
    for (const body of [APPROVE, CANCEL]) {
      expect(body).toMatch(/proposalId:\s*formData\.get\("proposalId"\)/u);
    }
    for (const body of [PROPOSE, APPROVE, CANCEL]) {
      expect(body).not.toMatch(/fromRoles:\s*formData/u);
      expect(body).not.toMatch(/toRoles:\s*formData/u);
    }
  });

  it("names the subject of a deactivation from the form, and nothing else", () => {
    // The form says which row was pressed; it never says who is pressing.
    expect(DEACTIVATE).toMatch(/sub:\s*formData\.get\("sub"\)/u);
  });

  it("refuses rather than falling back when the invitation window is misconfigured", () => {
    // The window is the whole exposure of a link nobody has used yet, so a setting that was given
    // and cannot be read is a refusal and never a silent seven days.
    expect(INVITE).toMatch(/ttl\.kind === "invalid"/u);
  });

  it("does not reach for the writer that would deadlock on the chain lock", () => {
    // `deactivateMember` appends inside its own transaction. A writer that opens one of its own
    // would take a second connection and wait on the lock this one holds.
    expect(SOURCE).not.toMatch(/createOperatorAuditWriter/u);
  });

  it("writes no line carrying the token: the state it returns is the only copy", () => {
    expect(SOURCE).not.toMatch(/console\.|process\.stdout/u);
    expect(SOURCE).not.toMatch(/stderr[\s\S]*outcome\.token/u);
  });
});
