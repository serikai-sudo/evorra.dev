import { ACCOUNT_EVENT_KINDS } from "@mcpshield/audit";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { readOperators, type OperatorAccountRow } from "./operators";
import {
  ACCOUNT_EVENT_LABEL,
  ACCOUNT_EVENT_TONE,
  DEACTIVATE_TEXT,
  DEACTIVATE_TONE,
  MEMBER_BLOCK_TEXT,
  PROVIDER_LABEL,
  REVOKE_TEXT,
  REVOKE_TONE,
  accountActivity,
  expiresInCopy,
  teamInvites,
  teamMembers,
  type AccountEventRow,
  type PendingInviteRow,
} from "./team-view";

/**
 * What the team screen shows, as a function of three reads and a clock.
 *
 * Pure, so every case here is the whole behaviour and not a sample of it. Three things are worth
 * stating about what is pinned: that a button is absent from the HTML wherever the writer would
 * refuse it, that a row the screen cannot describe is counted rather than drawn with blanks where
 * people belong, and that nothing a caller or a payload supplied is echoed into the view.
 */

const SOURCE = readFileSync(new URL("./team-view.ts", import.meta.url), "utf8");

const NOW = Date.UTC(2026, 11, 5, 12, 0, 0);
const VIEWER = "admin@bank.example";

function account(overrides: Partial<OperatorAccountRow> = {}): OperatorAccountRow {
  return {
    sub: "member@bank.example",
    email: "member@bank.example",
    roles: ["operator"],
    provider: "password",
    active: true,
    createdAt: new Date("2026-11-01T08:00:00.000Z"),
    ...overrides,
  };
}

function members(
  rows: readonly OperatorAccountRow[],
  viewer = VIEWER,
): ReturnType<typeof teamMembers> {
  return teamMembers(readOperators(rows), viewer);
}

function invite(overrides: Partial<PendingInviteRow> = {}): PendingInviteRow {
  return {
    id: "inv_AAAAAAAAAAAAAAAAAAAAAA",
    sub: "joiner@bank.example",
    roles: ["operator"],
    invitedBy: VIEWER,
    createdAt: new Date(NOW - 3_600_000),
    expiresAt: new Date(NOW + 86_400_000),
    ...overrides,
  };
}

function event(overrides: Partial<AccountEventRow> = {}): AccountEventRow {
  return {
    sequenceNumber: 42n,
    eventType: "operator_invited",
    recordedAt: new Date(NOW),
    payload: {
      kind: "operator_invited",
      operatorSub: VIEWER,
      subjectSub: "joiner@bank.example",
      roles: ["operator"],
      outcome: "success",
    },
    ...overrides,
  };
}

describe("the members list", () => {
  it("is ordered by address, not by the order the register returned", () => {
    const read = members([
      account({ sub: "zara@bank.example", email: "zara@bank.example" }),
      account({ sub: "ayan@bank.example", email: "ayan@bank.example" }),
      account({ sub: "marat@bank.example", email: "marat@bank.example" }),
    ]);
    expect(read.members.map((row) => row.sub)).toEqual([
      "ayan@bank.example",
      "marat@bank.example",
      "zara@bank.example",
    ]);
  });

  it("is total even when two accounts share a millisecond", () => {
    const born = new Date("2026-11-01T08:00:00.000Z");
    const first = members([
      account({ sub: "b@bank.example", email: "b@bank.example", createdAt: born }),
      account({ sub: "a@bank.example", email: "a@bank.example", createdAt: born }),
    ]);
    const second = members([
      account({ sub: "a@bank.example", email: "a@bank.example", createdAt: born }),
      account({ sub: "b@bank.example", email: "b@bank.example", createdAt: born }),
    ]);
    expect(first.members.map((row) => row.sub)).toEqual(second.members.map((row) => row.sub));
  });

  it("orders by code points, and says so in its source", () => {
    // A collation is a locale, and the order of this list must not depend on the ICU build the
    // console happens to run on. A call, not the word: the source says why it is not used.
    expect(SOURCE).not.toMatch(/\.localeCompare\(/u);
  });

  it("offers no button where the writer would refuse one", () => {
    const read = members([
      account({ sub: VIEWER, email: VIEWER, roles: ["admin"] }),
      account({ sub: "ops@bank.example", email: "ops@bank.example" }),
      account({ sub: "gone@bank.example", email: "gone@bank.example", active: false }),
    ]);
    const byId = new Map(read.members.map((row) => [row.sub, row]));
    expect(byId.get(VIEWER)).toMatchObject({ mayDeactivate: false, blockedReason: "self" });
    expect(byId.get("gone@bank.example")).toMatchObject({
      mayDeactivate: false,
      blockedReason: "already_inactive",
    });
    expect(byId.get("ops@bank.example")?.mayDeactivate).toBe(true);
    expect(byId.get("ops@bank.example")?.blockedReason).toBeUndefined();
  });

  it("holds the last active admin back, and lets a second one go", () => {
    const only = members([
      account({ sub: VIEWER, email: VIEWER, roles: ["admin"] }),
      account({ sub: "other@bank.example", email: "other@bank.example", roles: ["admin"] }),
    ]).members;
    // Two admins: each may deactivate the other, and neither may deactivate themselves.
    expect(only.find((row) => row.sub === "other@bank.example")?.mayDeactivate).toBe(true);

    const lone = members(
      [
        account({ sub: "solo@bank.example", email: "solo@bank.example", roles: ["admin"] }),
        account({ sub: "ops@bank.example", email: "ops@bank.example" }),
      ],
      "ops@bank.example",
    ).members;
    expect(lone.find((row) => row.sub === "solo@bank.example")).toMatchObject({
      mayDeactivate: false,
      blockedReason: "last_admin",
    });
    // And a deactivated admin does not count as one that remains.
    const dormant = members(
      [
        account({ sub: "solo@bank.example", email: "solo@bank.example", roles: ["admin"] }),
        account({
          sub: "old@bank.example",
          email: "old@bank.example",
          roles: ["admin"],
          active: false,
        }),
      ],
      "ops@bank.example",
    );
    expect(dormant.activeAdmins).toBe(1);
  });

  it("names how each account signs in, and carries the unreadable count through", () => {
    const read = members([
      account({ sub: "a@bank.example", email: "a@bank.example", provider: "google" }),
      account({ sub: "b@bank.example", email: "b@bank.example", roles: ["root"] }),
    ]);
    expect(read.members).toHaveLength(1);
    expect(read.members[0]?.provider).toBe("google");
    expect(read.unreadable).toBe(1);
  });
});

describe("the open invitations", () => {
  it("marks one past its window and keeps it in the list", () => {
    const read = teamInvites([invite({ expiresAt: new Date(NOW - 1) })], NOW);
    expect(read.invites).toHaveLength(1);
    expect(read.invites[0]?.expired).toBe(true);
    expect(read.invites[0]?.window).toBe("expired");
  });

  it("refuses at exactly the instant the claim page refuses", () => {
    // `readPendingInvite` treats `expires_at <= now` as gone, so a link it will not honour must
    // not read as live here.
    expect(teamInvites([invite({ expiresAt: new Date(NOW) })], NOW).invites[0]?.expired).toBe(true);
    expect(teamInvites([invite({ expiresAt: new Date(NOW + 1) })], NOW).invites[0]?.expired).toBe(
      false,
    );
  });

  it("says how long is left in the coarsest unit that still says something", () => {
    expect(expiresInCopy(30_000)).toBe("expires in under a minute");
    expect(expiresInCopy(60_000)).toBe("expires in 1 min");
    expect(expiresInCopy(59 * 60_000)).toBe("expires in 59 min");
    expect(expiresInCopy(60 * 60_000)).toBe("expires in 1 h");
    expect(expiresInCopy(47 * 3_600_000)).toBe("expires in 47 h");
    expect(expiresInCopy(48 * 3_600_000)).toBe("expires in 2 days");
    expect(expiresInCopy(7 * 24 * 3_600_000)).toBe("expires in 7 days");
  });

  it("shows the strongest role an invitation carries, and counts one it cannot read", () => {
    expect(teamInvites([invite({ roles: ["reviewer", "operator"] })], NOW).invites[0]?.role).toBe(
      "operator",
    );
    const unreadable = teamInvites([invite({ roles: ["root"] }), invite({ roles: [] })], NOW);
    expect(unreadable.invites).toEqual([]);
    expect(unreadable.unreadable).toBe(2);
  });

  it("carries an absent creation instant through rather than inventing one", () => {
    const read = teamInvites([invite({ createdAt: null })], NOW);
    expect(read.invites[0]?.createdAt).toBeUndefined();
    expect(read.invites[0]?.expiresAt).toBe(new Date(NOW + 86_400_000).toISOString());
  });
});

describe("the account tail", () => {
  it("knows exactly the four kinds the chain holds, and no others", () => {
    // Keyed off the type `@mcpshield/audit` exports, so a fifth kind there is a type error here
    // until it has words; this pins the runtime side of the same claim.
    expect(Object.keys(ACCOUNT_EVENT_LABEL).sort()).toEqual([...ACCOUNT_EVENT_KINDS].sort());
    expect(Object.keys(ACCOUNT_EVENT_TONE).sort()).toEqual([...ACCOUNT_EVENT_KINDS].sort());
  });

  it("names who it was about, who did it, and what changed", () => {
    const read = accountActivity(
      [
        event(),
        event({
          sequenceNumber: 41n,
          eventType: "operator_activated",
          payload: {
            operatorSub: "joiner@bank.example",
            subjectSub: "joiner@bank.example",
            roles: ["operator"],
          },
        }),
        event({
          sequenceNumber: 40n,
          eventType: "role_changed",
          payload: {
            operatorSub: VIEWER,
            subjectSub: "ops@bank.example",
            fromRoles: ["reviewer"],
            toRoles: ["operator"],
          },
        }),
        event({
          sequenceNumber: 39n,
          eventType: "operator_deactivated",
          payload: { operatorSub: VIEWER, subjectSub: "gone@bank.example" },
        }),
      ],
      25,
    );
    expect(read.events.map((row) => [row.kind, row.subject, row.actor, row.detail])).toEqual([
      ["operator_invited", "joiner@bank.example", VIEWER, "as operator"],
      ["operator_activated", "joiner@bank.example", "joiner@bank.example", "as operator"],
      // Both sides, because a trail that named only the new roles would not tell a promotion from
      // a demotion.
      ["role_changed", "ops@bank.example", VIEWER, "reviewer → operator"],
      ["operator_deactivated", "gone@bank.example", VIEWER, ""],
    ]);
  });

  it("leaves out an entry it cannot describe, and counts it", () => {
    const read = accountActivity(
      [
        event({ eventType: "operator_login" }),
        event({ sequenceNumber: 41n, payload: undefined }),
        event({ sequenceNumber: 40n, payload: { operatorSub: VIEWER } }),
        event({ sequenceNumber: 39n, payload: { subjectSub: "a@bank.example" } }),
        event({ sequenceNumber: 38n, payload: "not an object" }),
        event({ sequenceNumber: 0n }),
      ],
      25,
    );
    expect(read.events).toEqual([]);
    expect(read.unreadable).toBe(6);
  });

  it("calls no getter and walks no prototype when it reads a payload", () => {
    const hostile = Object.create({
      operatorSub: VIEWER,
      subjectSub: "inherited@bank.example",
    }) as Record<string, unknown>;
    Object.defineProperty(hostile, "subjectSub", {
      enumerable: true,
      get: () => {
        throw new Error("read");
      },
    });
    const read = accountActivity([event({ payload: hostile })], 25);
    expect(read.events).toEqual([]);
    expect(read.unreadable).toBe(1);
  });

  it("takes its cursor from the rows the register gave, not from the ones it could read", () => {
    // A cursor derived from the kept rows would stop paging the moment one payload failed to
    // parse, and everything behind it would become unreachable rather than merely unreadable.
    const full = accountActivity(
      [event({ sequenceNumber: 9n }), event({ sequenceNumber: 8n, payload: undefined })],
      2,
    );
    expect(full.nextBefore).toBe(8);
    expect(full.events).toHaveLength(1);

    // A page that was not full is the end of the chain.
    expect(accountActivity([event({ sequenceNumber: 9n })], 2).nextBefore).toBeUndefined();
    // And there is nothing before the first entry.
    expect(accountActivity([event({ sequenceNumber: 1n })], 1).nextBefore).toBeUndefined();
    expect(accountActivity([], 1).nextBefore).toBeUndefined();
  });
});

describe("what the screen says", () => {
  it("has a sentence for every refusal either writer can give", () => {
    expect(Object.keys(REVOKE_TEXT).sort()).toEqual([
      "already_claimed",
      "already_revoked",
      "forbidden",
      "not_found",
      "unavailable",
    ]);
    expect(Object.keys(REVOKE_TONE).sort()).toEqual(Object.keys(REVOKE_TEXT).sort());
    expect(Object.keys(DEACTIVATE_TEXT).sort()).toEqual([
      "already_inactive",
      "forbidden",
      "invalid_sub",
      "last_admin",
      "not_found",
      "self",
      "unavailable",
    ]);
    expect(Object.keys(DEACTIVATE_TONE).sort()).toEqual(Object.keys(DEACTIVATE_TEXT).sort());
  });

  it("says plainly when nothing changed", () => {
    for (const code of ["forbidden", "unavailable"] as const) {
      expect(REVOKE_TEXT[code]).toContain("Nothing changed");
      expect(DEACTIVATE_TEXT[code]).toContain("Nothing changed");
    }
  });

  it("repeats nothing a caller or a payload supplied", () => {
    const sentences = [
      ...Object.values(REVOKE_TEXT),
      ...Object.values(DEACTIVATE_TEXT),
      ...Object.values(MEMBER_BLOCK_TEXT),
      ...Object.values(ACCOUNT_EVENT_LABEL),
    ];
    for (const sentence of sentences) {
      expect(sentence, sentence).not.toMatch(/@|inv_|token|password|secret|seed|SELECT|UPDATE/iu);
    }
    // The provider labels name an authentication method, so one of them says the word "password"
    // on purpose. What they must not carry is a value out of a row.
    for (const label of Object.values(PROVIDER_LABEL)) {
      expect(label, label).not.toMatch(/@|inv_|secret|seed|SELECT|UPDATE/iu);
    }
  });

  it("is frozen and deterministic", () => {
    const first = members([account()]);
    const second = members([account()]);
    expect(first).toEqual(second);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.members)).toBe(true);
    expect(Object.isFrozen(first.members[0])).toBe(true);
    expect(Object.isFrozen(teamInvites([invite()], NOW).invites[0])).toBe(true);
    expect(Object.isFrozen(accountActivity([event()], 25).events[0])).toBe(true);
  });

  it("lets nothing a row supplied into a value of the view", () => {
    const view = {
      members: members([
        account({
          sub: "secret-token@bank.example",
          email: "secret-token@bank.example",
          provider: "surprise",
        }),
      ]),
      invites: teamInvites([invite({ id: "inv_SECRETSECRETSECRETSE" })], NOW),
      events: accountActivity(
        [
          event({
            payload: {
              operatorSub: VIEWER,
              subjectSub: "joiner@bank.example",
              roles: ["operator"],
              tokenHash: "deadbeef",
              password: "hunter2",
            },
          }),
        ],
        25,
      ),
    };
    const serialised = JSON.stringify(view);
    // An invitation's id is the one caller value that must travel, because the button that
    // withdraws it names it — so the check is about the things that must not.
    expect(serialised).not.toContain("deadbeef");
    expect(serialised).not.toContain("hunter2");
    expect(serialised).not.toContain("surprise");
    expect(view.members.members[0]?.provider).toBe("password");
  });
});
