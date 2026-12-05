import { ACCOUNT_EVENT_KINDS } from "@mcpshield/audit";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { readOperators, type OperatorAccountRow } from "./operators";
import {
  ACCOUNT_EVENT_LABEL,
  ACCOUNT_EVENT_TONE,
  APPROVE_ROLE_TEXT,
  APPROVE_ROLE_TONE,
  CANCEL_ROLE_TEXT,
  CANCEL_ROLE_TONE,
  DEACTIVATE_TEXT,
  DEACTIVATE_TONE,
  MEMBER_BLOCK_TEXT,
  PROPOSAL_BLOCK_TEXT,
  PROPOSE_ROLE_TEXT,
  PROPOSE_ROLE_TONE,
  PROVIDER_LABEL,
  REMAINING_CHOICES,
  REVOKE_TEXT,
  REVOKE_TONE,
  ROLE_CHANGE_CHOICES,
  accountActivity,
  expiresInCopy,
  promotionCandidates,
  roleChangeProposals,
  roleTransition,
  teamInvites,
  teamMembers,
  type AccountEventRow,
  type PendingInviteRow,
  type ProposalRow,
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
    // The three role-change acts. Keyed off the unions the writer exports, so a new code there is
    // a type error here until it has words; these pin the runtime side of the same claim.
    expect(Object.keys(PROPOSE_ROLE_TEXT).sort()).toEqual([
      "already_admin",
      "forbidden",
      "invalid_change",
      "invalid_sub",
      "last_admin",
      "not_admin",
      "not_found",
      "pending_exists",
      "subject_inactive",
      "unavailable",
      "unchanged",
    ]);
    expect(Object.keys(APPROVE_ROLE_TEXT).sort()).toEqual([
      "already_decided",
      "forbidden",
      "last_admin",
      "not_found",
      "self_approval",
      "stale",
      "subject",
      "subject_inactive",
      "unavailable",
    ]);
    expect(Object.keys(CANCEL_ROLE_TEXT).sort()).toEqual([
      "already_decided",
      "forbidden",
      "not_found",
      "subject",
      "unavailable",
    ]);
    expect(Object.keys(PROPOSE_ROLE_TONE).sort()).toEqual(Object.keys(PROPOSE_ROLE_TEXT).sort());
    expect(Object.keys(APPROVE_ROLE_TONE).sort()).toEqual(Object.keys(APPROVE_ROLE_TEXT).sort());
    expect(Object.keys(CANCEL_ROLE_TONE).sort()).toEqual(Object.keys(CANCEL_ROLE_TEXT).sort());
    expect(Object.keys(PROPOSAL_BLOCK_TEXT).sort()).toEqual(["proposer", "subject"]);
  });

  it("says plainly when nothing changed", () => {
    for (const code of ["forbidden", "unavailable"] as const) {
      expect(REVOKE_TEXT[code]).toContain("Nothing changed");
      expect(DEACTIVATE_TEXT[code]).toContain("Nothing changed");
      expect(PROPOSE_ROLE_TEXT[code]).toContain("Nothing changed");
      expect(APPROVE_ROLE_TEXT[code]).toContain("Nothing changed");
      expect(CANCEL_ROLE_TEXT[code]).toContain("Nothing changed");
    }
    // A refusal that stopped a role from moving says so where a reader could otherwise wonder
    // whether half of it happened: `role_changed` and the role are one transaction or neither.
    expect(APPROVE_ROLE_TEXT.stale).toContain("Propose it again");
    expect(APPROVE_ROLE_TEXT.self_approval).toContain("second admin");
  });

  it("repeats nothing a caller or a payload supplied", () => {
    const sentences = [
      ...Object.values(REVOKE_TEXT),
      ...Object.values(DEACTIVATE_TEXT),
      ...Object.values(MEMBER_BLOCK_TEXT),
      ...Object.values(ACCOUNT_EVENT_LABEL),
      ...Object.values(PROPOSE_ROLE_TEXT),
      ...Object.values(APPROVE_ROLE_TEXT),
      ...Object.values(CANCEL_ROLE_TEXT),
      ...Object.values(PROPOSAL_BLOCK_TEXT),
      ...ROLE_CHANGE_CHOICES.map((choice) => `${choice.title} ${choice.summary}`),
      ...REMAINING_CHOICES.map((choice) => choice.title),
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

describe("the proposals waiting for a second admin", () => {
  function proposal(overrides: Partial<ProposalRow> = {}): ProposalRow {
    return {
      id: "rc_AAAAAAAAAAAAAAAAAAAAAA",
      proposerSub: VIEWER,
      subjectSub: "member@bank.example",
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
      createdAt: new Date(NOW),
      ...overrides,
    };
  }

  it("offers no control where the writer would refuse one, and says which", () => {
    // Absent from that viewer's HTML, not offered and then declined. It is not a check: the
    // action asks again and the register's four-eyes CHECK holds even if both were wrong.
    const mine = roleChangeProposals([proposal()], VIEWER).proposals[0];
    expect(mine?.mayApprove).toBe(false);
    expect(mine?.mayCancel).toBe(true);
    expect(mine?.blockedReason).toBe("proposer");

    // The subject may do neither — a demotion its subject could withdraw is a veto, and four eyes
    // would be defeated by the simpler of the two buttons.
    const about = roleChangeProposals([proposal({ subjectSub: VIEWER })], VIEWER).proposals[0];
    expect(about?.mayApprove).toBe(false);
    expect(about?.mayCancel).toBe(false);
    expect(about?.blockedReason).toBe("subject");

    const other = roleChangeProposals([proposal()], "third@bank.example").proposals[0];
    expect(other?.mayApprove).toBe(true);
    expect(other?.mayCancel).toBe(true);
    expect(other?.blockedReason).toBeUndefined();
  });

  it("prefers the stronger reason when the viewer is both proposer and subject", () => {
    // One admin proposing to stand down. `subject` is the stronger of the two, because it blocks
    // withdrawal as well, and showing them `proposer` would offer a button the writer refuses.
    const view = roleChangeProposals([proposal({ subjectSub: VIEWER })], VIEWER).proposals[0];
    expect(view?.blockedReason).toBe("subject");
    expect(view?.mayCancel).toBe(false);
  });

  it("says which direction a proposal goes in, strongest role first", () => {
    const grant = roleChangeProposals([proposal()], "third@bank.example").proposals[0];
    expect(grant?.grantsAdmin).toBe(true);
    expect(grant?.fromRoles).toEqual(["operator"]);
    expect(grant?.toRoles).toEqual(["admin", "operator"]);
    expect(roleTransition(grant?.fromRoles ?? [], grant?.toRoles ?? [])).toBe(
      "operator → admin, operator",
    );

    const revoke = roleChangeProposals(
      [proposal({ fromRoles: ["admin"], toRoles: ["reviewer"] })],
      "third@bank.example",
    ).proposals[0];
    expect(revoke?.grantsAdmin).toBe(false);
    expect(roleTransition(revoke?.fromRoles ?? [], revoke?.toRoles ?? [])).toBe("admin → reviewer");
    // A proposal between two sets that both hold admin grants nothing, whatever else it moves.
    const neither = roleChangeProposals(
      [proposal({ fromRoles: ["admin", "reviewer"], toRoles: ["admin", "operator"] })],
      "third@bank.example",
    ).proposals[0];
    expect(neither?.grantsAdmin).toBe(false);
  });

  it("is ordered by id in code points, and says so in its source", () => {
    const read = roleChangeProposals(
      [
        proposal({ id: "rc_CCCCCCCCCCCCCCCCCCCCCC" }),
        proposal({ id: "rc_AAAAAAAAAAAAAAAAAAAAAA" }),
        proposal({ id: "rc_BBBBBBBBBBBBBBBBBBBBBB" }),
      ],
      "third@bank.example",
    );
    expect(read.proposals.map((one) => one.id)).toEqual([
      "rc_AAAAAAAAAAAAAAAAAAAAAA",
      "rc_BBBBBBBBBBBBBBBBBBBBBB",
      "rc_CCCCCCCCCCCCCCCCCCCCCC",
    ]);
    // `created_at` is truncated to the millisecond and is not a total order, and `ORDER BY id` in
    // SQL would follow the database's collation. A locale must not decide what an admin reads.
    expect(SOURCE).not.toContain(".localeCompare(");
  });

  it("counts a row it cannot describe rather than drawing it with blanks", () => {
    for (const roles of [["wizard"], [], "admin", null, 7, [null]]) {
      const read = roleChangeProposals(
        [proposal({ fromRoles: roles }), proposal({ toRoles: roles })],
        VIEWER,
      );
      expect(read.proposals, JSON.stringify(roles)).toEqual([]);
      expect(read.unreadable, JSON.stringify(roles)).toBe(2);
    }
    // A repeat is read and normalised: `roles <@ '[...]'::jsonb` is containment and admits one.
    const repeated = roleChangeProposals(
      [proposal({ fromRoles: ["operator", "operator"] })],
      VIEWER,
    );
    expect(repeated.unreadable).toBe(0);
    expect(repeated.proposals[0]?.fromRoles).toEqual(["operator"]);
  });

  it("carries an absent creation instant through rather than inventing one", () => {
    const view = roleChangeProposals([proposal({ createdAt: null })], VIEWER).proposals[0];
    expect(view).not.toHaveProperty("createdAt");
    expect(roleChangeProposals([proposal()], VIEWER).proposals[0]?.createdAt).toBe(
      new Date(NOW).toISOString(),
    );
  });

  it("offers the active members as subjects, and nobody else", () => {
    // Derived from the members read the screen has already loaded, so the dropdown costs no extra
    // query. A deactivated account is left out because the writer refuses it.
    const read = teamMembers(
      readOperators([
        account({ sub: "a@bank.example", email: "a@bank.example" }),
        account({ sub: "b@bank.example", email: "b@bank.example", active: false }),
        account({ sub: VIEWER, email: VIEWER, roles: ["admin"] }),
      ]),
      VIEWER,
    );
    expect(promotionCandidates(read).map((one) => one.sub)).toEqual(["a@bank.example", VIEWER]);
    // The viewer is a candidate: an admin may propose standing down, and a second admin still
    // has to approve it. Granting to oneself cannot arise — they are an admin already.
    expect(Object.isFrozen(promotionCandidates(read))).toBe(true);
  });

  it("is frozen and deterministic", () => {
    const first = roleChangeProposals([proposal()], VIEWER);
    const second = roleChangeProposals([proposal()], VIEWER);
    expect(first).toEqual(second);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.proposals)).toBe(true);
    expect(Object.isFrozen(first.proposals[0])).toBe(true);
  });

  it("lets nothing a row supplied into a value of the view", () => {
    const view = roleChangeProposals(
      [
        proposal({
          id: "rc_SECRETSECRETSECRETSEC",
          subjectSub: "secret-seed@bank.example",
          proposerSub: "token@bank.example",
        }),
      ],
      VIEWER,
    );
    // The id and the two addresses are the view's own fields and belong there; what must not
    // happen is a row's text reaching a sentence or a tone.
    const texts = [
      ...Object.values(PROPOSE_ROLE_TEXT),
      ...Object.values(APPROVE_ROLE_TEXT),
      ...Object.values(CANCEL_ROLE_TEXT),
      ...Object.values(PROPOSAL_BLOCK_TEXT),
    ].join(" ");
    for (const secret of ["rc_SECRET", "secret-seed", "token@bank"]) {
      expect(texts, secret).not.toContain(secret);
    }
    expect(view.proposals[0]?.subjectName).not.toContain("@");
  });
});
