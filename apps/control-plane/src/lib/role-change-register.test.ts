import { auditEvents, operatorMemberships, roleChangeProposals } from "@mcpshield/db";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import {
  approveRoleChange,
  cancelRoleChange,
  proposeRoleChange,
  type ApproveRoleChangeResult,
  type CancelRoleChangeResult,
  type ProposeRoleChangeResult,
} from "./role-change-register";

/**
 * Granting and revoking `admin`, with the register faked.
 *
 * The writes themselves are proved against a real register in `invite-claim.integration.test.ts`,
 * which is also where the audit payload is read back and `verifyAuditChain` is run over it. What
 * is pinned here is the reasoning: who is refused and in which order, that nothing below the role
 * gate touches the register at all, and — through an ordered log of everything the fake was asked
 * to do — that the chain lock comes before the first read of an approval, that the `role_changed`
 * entry is written inside the same transaction as the role, and that a refusal decided after the
 * role has moved rolls the whole thing back.
 */

const ADMIN = "admin@bank.example";
const OTHER_ADMIN = "second@bank.example";
const MEMBER = "member@bank.example";
const NOW = 1_700_000_000_000;
const PROPOSAL = "rc_AAAAAAAAAAAAAAAAAAAAAA";

const SOURCE = readFileSync(new URL("./role-change-register.ts", import.meta.url), "utf8");

type Row = Record<string, unknown>;

/** One queued answer, labelled with the table it belongs to so a reordering cannot pass. */
type Answer = { readonly table: string; readonly rows: readonly Row[] };

function tableName(table: unknown): string {
  for (const symbol of Object.getOwnPropertySymbols(table)) {
    if (symbol.description?.includes("Name") === true) {
      const value: unknown = (table as Record<symbol, unknown>)[symbol];
      if (typeof value === "string") {
        return value;
      }
    }
  }
  throw new Error("not a table");
}

const ACCOUNTS = tableName(operatorMemberships);
const PROPOSALS = tableName(roleChangeProposals);
const EVENTS = tableName(auditEvents);

function answer(table: unknown, rows: readonly Row[]): Answer {
  return { table: tableName(table), rows };
}

type Fake = {
  readonly db: Parameters<typeof proposeRoleChange>[0]["db"];
  /** Everything the register was asked to do, in order, including raw statements. */
  readonly log: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
  readonly updates: { readonly table: string; readonly values: Row }[];
};

/**
 * Enough of drizzle for these three writers. `execute` is logged as well as the queries, because
 * the whole point of a prologue is which statements run before the first SELECT, and a fake that
 * swallowed it could not tell an approval's chain lock from a proposal's absence of one.
 *
 * `updateReturns` is keyed by table because an approval updates two of them and the rowcount of
 * each is a separate decision: one empty answer is how each post-write refusal is reached.
 */
function fakeDb(options: {
  readonly answers?: readonly Answer[];
  readonly failAt?: string;
  readonly error?: Error;
  readonly updateReturns?: Readonly<Record<string, readonly Row[]>>;
}): Fake {
  const queue = [...(options.answers ?? [])];
  const log: string[] = [];
  const inserts: { table: string; values: Row }[] = [];
  const updates: { table: string; values: Row }[] = [];
  const returning: Readonly<Record<string, readonly Row[]>> = {
    [ACCOUNTS]: [{ sub: MEMBER }],
    [PROPOSALS]: [{ id: PROPOSAL, subjectSub: MEMBER }],
    ...options.updateReturns,
  };

  const take = (table: unknown): readonly Row[] => {
    const name = tableName(table);
    log.push(`select:${name}`);
    const next = queue.shift();
    if (next === undefined) {
      throw new Error(`unexpected select on ${name}`);
    }
    if (next.table !== name) {
      throw new Error(`expected select on ${next.table}, got ${name}`);
    }
    if (options.failAt === `select:${name}`) {
      throw options.error ?? new Error("select failed");
    }
    return next.rows;
  };

  const writer = (): Record<string, unknown> => ({
    execute: () => {
      log.push("execute");
      return Promise.resolve({ rows: [{ ms: String(NOW) }] });
    },
    select: () => ({
      from: (table: unknown) => {
        const rows = take(table);
        const builder = {
          where: () => builder,
          orderBy: () => builder,
          limit: () => builder,
          for: () => builder,
          then: (resolve: (value: readonly Row[]) => unknown) =>
            Promise.resolve(rows).then(resolve),
        };
        return builder;
      },
    }),
    insert: (table: unknown) => ({
      values: (values: Row) => {
        const name = tableName(table);
        log.push(`insert:${name}`);
        if (options.failAt === `insert:${name}`) {
          return Promise.reject(options.error ?? new Error("insert failed"));
        }
        inserts.push({ table: name, values });
        return Promise.resolve(undefined);
      },
    }),
    update: (table: unknown) => ({
      set: (values: Row) => {
        const name = tableName(table);
        log.push(`update:${name}`);
        updates.push({ table: name, values });
        const builder = {
          where: () => builder,
          returning: () => Promise.resolve(returning[name] ?? []),
          then: (resolve: (value: unknown) => unknown) => Promise.resolve(undefined).then(resolve),
        };
        return builder;
      },
    }),
  });

  const db = {
    ...writer(),
    transaction: async (callback: (tx: unknown) => Promise<unknown>): Promise<unknown> => {
      log.push("begin");
      try {
        const result = await callback(writer());
        log.push("commit");
        return result;
      } catch (error) {
        log.push("rollback");
        throw error;
      }
    },
  } as unknown as Parameters<typeof proposeRoleChange>[0]["db"];

  return { db, log, inserts, updates };
}

function fixedRandom(byte: number): (bytes: number) => Uint8Array {
  return (bytes) => new Uint8Array(bytes).fill(byte);
}

async function propose(
  fake: Fake,
  overrides: Partial<Parameters<typeof proposeRoleChange>[1]> = {},
): Promise<ProposeRoleChangeResult> {
  return proposeRoleChange(
    { db: fake.db, clock: () => NOW, random: fixedRandom(0) },
    {
      actorSub: ADMIN,
      actorRoles: ["admin"],
      subjectSub: MEMBER,
      change: "grant",
      remaining: undefined,
      ...overrides,
    },
  );
}

async function approve(
  fake: Fake,
  overrides: Partial<Parameters<typeof approveRoleChange>[1]> = {},
): Promise<ApproveRoleChangeResult> {
  return approveRoleChange(
    { db: fake.db, clock: () => NOW },
    { actorSub: OTHER_ADMIN, actorRoles: ["admin"], proposalId: PROPOSAL, ...overrides },
  );
}

async function cancel(
  fake: Fake,
  overrides: Partial<Parameters<typeof cancelRoleChange>[1]> = {},
): Promise<CancelRoleChangeResult> {
  return cancelRoleChange(
    { db: fake.db, clock: () => NOW },
    { actorSub: OTHER_ADMIN, actorRoles: ["admin"], proposalId: PROPOSAL, ...overrides },
  );
}

const ADMIN_ROW: Row = { active: true, roles: ["admin"] };

/** The actor's row, then the subject's, then the pending lookup a proposal ends with. */
function proposeAnswers(options: {
  readonly actor?: readonly Row[];
  readonly subject?: readonly Row[];
  readonly admins?: readonly Row[];
  readonly pending?: readonly Row[];
}): readonly Answer[] {
  const queued: Answer[] = [
    answer(operatorMemberships, options.actor ?? [ADMIN_ROW]),
    answer(operatorMemberships, options.subject ?? [{ active: true, roles: ["operator"] }]),
  ];
  if (options.admins !== undefined) {
    queued.push(answer(operatorMemberships, options.admins));
  }
  queued.push(answer(roleChangeProposals, options.pending ?? []));
  return queued;
}

/** The actor's row, the proposal, the subject's row, then the chain head the appender reads. */
function approveAnswers(options: {
  readonly actor?: readonly Row[];
  readonly proposal?: readonly Row[];
  readonly subject?: readonly Row[];
  readonly admins?: readonly Row[];
  /** For a proposal the writer refuses before it reads the subject at all. */
  readonly skipSubject?: boolean;
}): readonly Answer[] {
  const queued: Answer[] = [
    answer(operatorMemberships, options.actor ?? [ADMIN_ROW]),
    answer(
      roleChangeProposals,
      options.proposal ?? [
        {
          proposerSub: ADMIN,
          subjectSub: MEMBER,
          fromRoles: ["operator"],
          toRoles: ["admin", "operator"],
          state: "pending",
        },
      ],
    ),
  ];
  if (options.skipSubject !== true) {
    queued.push(
      answer(operatorMemberships, options.subject ?? [{ active: true, roles: ["operator"] }]),
    );
  }
  if (options.admins !== undefined) {
    queued.push(answer(operatorMemberships, options.admins));
  }
  queued.push(answer(auditEvents, []));
  return queued;
}

describe("proposing a role change", () => {
  it("records the transition the register held, not the one the form named", async () => {
    const fake = fakeDb({ answers: proposeAnswers({}) });
    await expect(propose(fake)).resolves.toEqual({
      ok: true,
      id: "rc_AAAAAAAAAAAAAAAAAAAAAA",
      subjectSub: MEMBER,
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
    });
    // Both sides come from the locked row. A form that could name them could name any pair, and
    // the approver would be agreeing to whatever the proposer typed.
    const values = fake.inserts[0]?.values;
    expect(values?.["proposerSub"]).toBe(ADMIN);
    expect(values?.["subjectSub"]).toBe(MEMBER);
    expect(values?.["fromRoles"]).toEqual(["operator"]);
    expect(values?.["toRoles"]).toEqual(["admin", "operator"]);
    expect(values?.["state"]).toBe("pending");
    expect(values?.["createdAt"]).toEqual(new Date(NOW));
    // The three decision columns stay NULL together; the database refuses any part of that set on
    // its own, so naming one here would abort the transaction.
    for (const column of ["approverSub", "cancelledBy", "decidedAt"]) {
      expect(values?.[column], column).toBeUndefined();
    }
  });

  it("takes its timeouts and no chain lock, because it appends no entry", async () => {
    const fake = fakeDb({ answers: proposeAnswers({}) });
    await propose(fake);
    // Two statements before the first read, not three: `audit_chain_lock` serialises every audit
    // write in the deployment, and a proposal has no entry to serialise.
    expect(fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      `select:${ACCOUNTS}`,
      `select:${ACCOUNTS}`,
      `select:${PROPOSALS}`,
      `insert:${PROPOSALS}`,
      "commit",
    ]);
    expect(fake.inserts.map((row) => row.table)).toEqual([PROPOSALS]);
  });

  it("refuses a caller whose session is not an admin's, and asks the register nothing", async () => {
    const fake = fakeDb({});
    await expect(propose(fake, { actorRoles: ["operator"] })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    await expect(propose(fake, { actorRoles: [] })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    // Nothing below the gate discovers whether the deployment even has a database.
    expect(fake.log).toEqual([]);
  });

  it("refuses an intent it cannot read, before it reads anything", async () => {
    const cases: readonly { readonly change: unknown; readonly remaining?: unknown }[] = [
      { change: undefined },
      { change: null },
      { change: "" },
      { change: "promote" },
      { change: "Grant" },
      { change: ["grant"] },
      { change: { kind: "grant" } },
      // A revocation has to say what is kept: "whatever was there minus admin" would be a
      // different change from the one the approver reads.
      { change: "revoke" },
      { change: "revoke", remaining: undefined },
      { change: "revoke", remaining: "admin" },
      { change: "revoke", remaining: "" },
      { change: "revoke", remaining: ["operator"] },
    ];
    for (const one of cases) {
      const fake = fakeDb({});
      await expect(propose(fake, one), JSON.stringify(one)).resolves.toEqual({
        ok: false,
        code: "invalid_change",
      });
      expect(fake.log, JSON.stringify(one)).toEqual([]);
    }
  });

  it("refuses an address it could not hold, and asks the register nothing", async () => {
    for (const subjectSub of ["", "nobody", "two@@bank.example", 7, null, undefined, {}]) {
      const fake = fakeDb({});
      await expect(propose(fake, { subjectSub }), JSON.stringify(subjectSub)).resolves.toEqual({
        ok: false,
        code: "invalid_sub",
      });
      expect(fake.log, JSON.stringify(subjectSub)).toEqual([]);
    }
  });

  it("refuses an actor the register no longer knows as an active admin, and writes nothing", async () => {
    for (const actor of [
      [{ active: false, roles: ["admin"] }],
      [{ active: true, roles: ["operator"] }],
      [{ active: true, roles: "admin" }],
      [],
    ]) {
      const fake = fakeDb({ answers: [answer(operatorMemberships, actor)] });
      await expect(propose(fake), JSON.stringify(actor)).resolves.toEqual({
        ok: false,
        code: "forbidden",
      });
      // A session carries its roles for fifteen minutes without consulting the register, so a
      // deactivated or demoted admin is visible only here.
      expect(fake.inserts).toEqual([]);
    }
  });

  it("tells apart the four ways a transition is not one", async () => {
    const cases: readonly [Row, Partial<Parameters<typeof proposeRoleChange>[1]>, string][] = [
      [{ active: true, roles: ["admin"] }, { change: "grant" }, "already_admin"],
      [{ active: true, roles: ["admin", "operator"] }, { change: "grant" }, "already_admin"],
      [
        { active: true, roles: ["operator"] },
        { change: "revoke", remaining: "operator" },
        "not_admin",
      ],
      [{ active: false, roles: ["operator"] }, { change: "grant" }, "subject_inactive"],
    ];
    for (const [subject, overrides, code] of cases) {
      const fake = fakeDb({ answers: proposeAnswers({ subject: [subject] }) });
      await expect(propose(fake, overrides), code).resolves.toEqual({ ok: false, code });
      expect(fake.inserts, code).toEqual([]);
    }
    // A revocation installs exactly what the proposer named, so dropping `admin` from an admin
    // who is also an operator leaves `operator` alone — not "whatever was there minus admin",
    // which would be a different change from the one the approver reads.
    const narrowed = fakeDb({
      answers: proposeAnswers({
        subject: [{ active: true, roles: ["admin", "operator"] }],
        admins: [{ others: 1 }],
      }),
    });
    await expect(
      propose(narrowed, { change: "revoke", remaining: "reviewer" }),
    ).resolves.toMatchObject({ ok: true, fromRoles: ["admin", "operator"], toRoles: ["reviewer"] });
    // `unchanged` is unreachable from this form, and that is a property of the form rather than of
    // the writer: a revocation always names a role that is not `admin`, so the result always
    // differs from a role set that contained one. The code exists because `targetRoles` is
    // exhaustive over its own outcomes, and this pins that nothing reaches it today.
    expect(SOURCE).toContain('return "unchanged"');
  });

  it("refuses a subject the register does not hold", async () => {
    const fake = fakeDb({ answers: proposeAnswers({ subject: [] }) });
    await expect(propose(fake)).resolves.toEqual({ ok: false, code: "not_found" });
    expect(fake.inserts).toEqual([]);
  });

  it("asks whether an admin would be left, and only when one is being taken away", async () => {
    // A grant takes nobody's `admin`, so the count is not asked: the queue holds no answer for it
    // and an extra read would fail the fake.
    const grant = fakeDb({ answers: proposeAnswers({}) });
    await expect(propose(grant)).resolves.toMatchObject({ ok: true });
    expect(grant.log.filter((entry) => entry === `select:${ACCOUNTS}`)).toHaveLength(2);

    const spare = fakeDb({
      answers: proposeAnswers({
        subject: [{ active: true, roles: ["admin"] }],
        admins: [{ others: 1 }],
      }),
    });
    await expect(
      propose(spare, { change: "revoke", remaining: "operator" }),
    ).resolves.toMatchObject({ ok: true, toRoles: ["operator"] });

    const alone = fakeDb({
      answers: proposeAnswers({
        subject: [{ active: true, roles: ["admin"] }],
        admins: [{ others: 0 }],
      }),
    });
    await expect(propose(alone, { change: "revoke", remaining: "operator" })).resolves.toEqual({
      ok: false,
      code: "last_admin",
    });
    expect(alone.inserts).toEqual([]);

    // A count that cannot be read is not a licence to remove the last admin.
    for (const admins of [[], [{ others: undefined }], [{ others: 1.5 }], [{ others: "1" }]]) {
      const unreadable = fakeDb({
        answers: proposeAnswers({ subject: [{ active: true, roles: ["admin"] }], admins }),
      });
      await expect(
        propose(unreadable, { change: "revoke", remaining: "operator" }),
        JSON.stringify(admins),
      ).resolves.toEqual({ ok: false, code: "unavailable" });
      expect(unreadable.inserts, JSON.stringify(admins)).toEqual([]);
    }
  });

  it("lets an admin propose standing down, which a second admin still has to approve", async () => {
    // Four eyes holds either way, and an admin standing down is a thing that happens. Granting to
    // oneself cannot arise: the proposer is an admin already.
    const fake = fakeDb({
      answers: proposeAnswers({
        subject: [{ active: true, roles: ["admin"] }],
        admins: [{ others: 2 }],
      }),
    });
    await expect(
      propose(fake, { subjectSub: ADMIN, change: "revoke", remaining: "reviewer" }),
    ).resolves.toEqual({
      ok: true,
      id: PROPOSAL,
      subjectSub: ADMIN,
      fromRoles: ["admin"],
      toRoles: ["reviewer"],
    });
    expect(fake.inserts[0]?.values["proposerSub"]).toBe(ADMIN);
    expect(fake.inserts[0]?.values["subjectSub"]).toBe(ADMIN);
  });

  it("refuses a second live proposal about one person, by the read and by the index", async () => {
    const seen = fakeDb({ answers: proposeAnswers({ pending: [{ id: "rc_other" }] }) });
    await expect(propose(seen)).resolves.toEqual({ ok: false, code: "pending_exists" });
    expect(seen.inserts).toEqual([]);

    // The index is what holds on a tie: two admins proposing about the same person at the same
    // moment both pass the read, and one of them is told the same thing by the duplicate key.
    const duplicate = Object.assign(new Error("duplicate"), { code: "23505" });
    const raced = fakeDb({
      answers: proposeAnswers({}),
      failAt: `insert:${PROPOSALS}`,
      error: duplicate,
    });
    await expect(propose(raced)).resolves.toEqual({ ok: false, code: "pending_exists" });
    expect(raced.log.at(-1)).toBe("rollback");
  });

  it("refuses a subject whose row names a role this build cannot read", async () => {
    // Computing a transition from it would mean dropping that right, and dropping a right nobody
    // asked to drop is worse than refusing.
    for (const roles of [["wizard"], [], "admin", null, ["operator", 7]]) {
      const fake = fakeDb({ answers: proposeAnswers({ subject: [{ active: true, roles }] }) });
      await expect(propose(fake), JSON.stringify(roles)).resolves.toEqual({
        ok: false,
        code: "unavailable",
      });
      expect(fake.inserts, JSON.stringify(roles)).toEqual([]);
    }
    // A repeat is read, not refused: `roles <@ '[...]'::jsonb` is containment and admits one, so
    // a row can hold it. It is normalised away, which is what keeps `from_roles` comparable with
    // the subject's roles at approval time.
    const repeated = fakeDb({
      answers: proposeAnswers({ subject: [{ active: true, roles: ["operator", "operator"] }] }),
    });
    await expect(propose(repeated)).resolves.toEqual({
      ok: true,
      id: PROPOSAL,
      subjectSub: MEMBER,
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
    });
  });

  it("answers `unavailable` for a clock or a random source that did not answer as asked", async () => {
    for (const clock of [Number.NaN, Infinity, -1, 1.5, 8.65e15]) {
      const fake = fakeDb({});
      await expect(
        proposeRoleChange(
          { db: fake.db, clock: () => clock, random: fixedRandom(0) },
          {
            actorSub: ADMIN,
            actorRoles: ["admin"],
            subjectSub: MEMBER,
            change: "grant",
            remaining: undefined,
          },
        ),
        String(clock),
      ).resolves.toEqual({ ok: false, code: "unavailable" });
      expect(fake.log, String(clock)).toEqual([]);
    }
    const short = fakeDb({});
    await expect(
      proposeRoleChange(
        { db: short.db, clock: () => NOW, random: () => new Uint8Array(4) },
        {
          actorSub: ADMIN,
          actorRoles: ["admin"],
          subjectSub: MEMBER,
          change: "grant",
          remaining: undefined,
        },
      ),
    ).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(short.log).toEqual([]);
  });
});

describe("approving a role change", () => {
  it("moves the role and records it in one transaction, the chain lock first", async () => {
    const fake = fakeDb({ answers: approveAnswers({}) });
    await expect(approve(fake)).resolves.toEqual({
      ok: true,
      subjectSub: MEMBER,
      fromRoles: ["operator"],
      toRoles: ["admin", "operator"],
    });
    // Three statements before the first read: the two timeouts and `audit_chain_lock`. The lock
    // has to be first, before any SELECT freezes this transaction's snapshot — otherwise this
    // writer would roll back where it should queue.
    expect(fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      "execute",
      `select:${ACCOUNTS}`,
      `select:${PROPOSALS}`,
      `select:${ACCOUNTS}`,
      `update:${ACCOUNTS}`,
      `update:${PROPOSALS}`,
      "execute",
      `select:${EVENTS}`,
      "execute",
      `insert:${EVENTS}`,
      "commit",
    ]);
  });

  it("changes `roles` and nothing else, and decides the proposal once", async () => {
    const fake = fakeDb({ answers: approveAnswers({}) });
    await approve(fake);
    expect(fake.updates).toHaveLength(2);
    // Exhaustive: the `0009` guard raises on a change to any other column of an operator account,
    // so a second key here would abort the whole transaction on a real register.
    expect(fake.updates[0]).toEqual({
      table: ACCOUNTS,
      values: { roles: ["admin", "operator"] },
    });
    expect(fake.updates[1]).toEqual({
      table: PROPOSALS,
      values: { state: "approved", approverSub: OTHER_ADMIN, decidedAt: new Date(NOW) },
    });
  });

  it("records who approved, whose roles moved, and both sides of the change", async () => {
    const fake = fakeDb({ answers: approveAnswers({}) });
    await approve(fake);
    const values = fake.inserts[0]?.values;
    expect(fake.inserts).toHaveLength(1);
    expect(values?.["eventType"]).toBe("role_changed");
    // Operator events carry no tool name, and a CHECK ties the NULL to the kind.
    expect(values?.["toolName"]).toBeNull();
    const payload = JSON.stringify(values?.["payload"]);
    expect(payload).toContain(OTHER_ADMIN);
    expect(payload).toContain(MEMBER);
    // Both sides, because a trail naming only the new roles could not show what was given up.
    expect(payload).toContain("fromRoles");
    expect(payload).toContain("toRoles");
    // The proposer is not a party to the entry: the chain records who acted, and that is the
    // approver. The register keeps the proposer.
    expect(payload).not.toContain(ADMIN);
  });

  it("refuses a caller whose session is not an admin's, and asks the register nothing", async () => {
    const fake = fakeDb({});
    await expect(approve(fake, { actorRoles: ["operator"] })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    await expect(approve(fake, { actorSub: "nobody" })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    expect(fake.log).toEqual([]);
  });

  it("answers `not_found` for an id this console could not have minted", async () => {
    // The same answer as an id the register does not hold: to an admin both mean there is no such
    // proposal, and a second code would only tell a stale page from an edited one.
    for (const proposalId of [
      undefined,
      null,
      7,
      "",
      "rc_",
      PROPOSAL.slice(0, -1),
      `${PROPOSAL}A`,
      "inv_AAAAAAAAAAAAAAAAAAAAAA",
      "RC_AAAAAAAAAAAAAAAAAAAAAA",
      "rc_AAAAAAAAAAAAAAAAAAAAA+",
      { id: PROPOSAL },
    ]) {
      const fake = fakeDb({});
      await expect(approve(fake, { proposalId }), JSON.stringify(proposalId)).resolves.toEqual({
        ok: false,
        code: "not_found",
      });
      expect(fake.log, JSON.stringify(proposalId)).toEqual([]);
    }
    const missing = fakeDb({
      answers: [answer(operatorMemberships, [ADMIN_ROW]), answer(roleChangeProposals, [])],
    });
    await expect(approve(missing)).resolves.toEqual({ ok: false, code: "not_found" });
    expect(missing.updates).toEqual([]);
  });

  it("refuses the proposer, and refuses the subject, and tells them apart", async () => {
    // Both are refused by the database too. They are told apart here because an admin who pressed
    // Approve on their own proposal has made a different mistake from one who pressed it on a
    // change to themselves, and a constraint violation says neither.
    const own = fakeDb({ answers: approveAnswers({}) });
    await expect(approve(own, { actorSub: ADMIN })).resolves.toEqual({
      ok: false,
      code: "self_approval",
    });
    expect(own.updates).toEqual([]);
    expect(own.inserts).toEqual([]);

    const mine = fakeDb({
      answers: approveAnswers({
        proposal: [
          {
            proposerSub: ADMIN,
            subjectSub: OTHER_ADMIN,
            fromRoles: ["admin"],
            toRoles: ["operator"],
            state: "pending",
          },
        ],
      }),
    });
    await expect(approve(mine)).resolves.toEqual({ ok: false, code: "subject" });
    expect(mine.updates).toEqual([]);
  });

  it("refuses a decided proposal rather than deciding it twice", async () => {
    for (const state of ["approved", "cancelled", "pending "]) {
      const fake = fakeDb({
        answers: approveAnswers({
          proposal: [
            {
              proposerSub: ADMIN,
              subjectSub: MEMBER,
              fromRoles: ["operator"],
              toRoles: ["admin", "operator"],
              state,
            },
          ],
        }),
      });
      await expect(approve(fake), state).resolves.toEqual({ ok: false, code: "already_decided" });
      expect(fake.updates, state).toEqual([]);
    }
  });

  it("refuses a subject whose roles have moved since the proposal was made", async () => {
    // `stale` is why `from_roles` is stored at all: an approver agrees to a transition, and
    // installing `to_roles` over different roles would append an entry describing a change nobody
    // approved. The answer is to propose again from where they now are.
    for (const roles of [
      ["reviewer"],
      ["admin", "operator"],
      ["operator", "reviewer"],
      ["wizard"],
    ]) {
      const fake = fakeDb({
        answers: approveAnswers({ subject: [{ active: true, roles }] }),
      });
      await expect(approve(fake), JSON.stringify(roles)).resolves.toEqual({
        ok: false,
        code: "stale",
      });
      expect(fake.updates, JSON.stringify(roles)).toEqual([]);
      expect(fake.inserts, JSON.stringify(roles)).toEqual([]);
    }
  });

  it("asks again whether an admin would be left, in the transaction that moves them", async () => {
    const demotion: readonly Row[] = [
      {
        proposerSub: ADMIN,
        subjectSub: MEMBER,
        fromRoles: ["admin"],
        toRoles: ["operator"],
        state: "pending",
      },
    ];
    const spare = fakeDb({
      answers: approveAnswers({
        proposal: demotion,
        subject: [{ active: true, roles: ["admin"] }],
        admins: [{ others: 1 }],
      }),
    });
    await expect(approve(spare)).resolves.toMatchObject({ ok: true, toRoles: ["operator"] });

    // Reachable only with a fake, and that is the honest statement about it: the approver is an
    // active admin and is not the subject, so a real register always has one left. The count is
    // kept because this is the transaction that writes, and the propose path is what refuses the
    // lone admin standing down.
    const alone = fakeDb({
      answers: approveAnswers({
        proposal: demotion,
        subject: [{ active: true, roles: ["admin"] }],
        admins: [{ others: 0 }],
      }),
    });
    await expect(approve(alone)).resolves.toEqual({ ok: false, code: "last_admin" });
    expect(alone.updates).toEqual([]);

    const unreadable = fakeDb({
      answers: approveAnswers({
        proposal: demotion,
        subject: [{ active: true, roles: ["admin"] }],
        admins: [],
      }),
    });
    await expect(approve(unreadable)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(unreadable.updates).toEqual([]);
  });

  it("rolls the role back when a refusal is decided after it has moved", async () => {
    // Returning here instead of throwing would commit the role change and then report that
    // nothing happened — the finding 2A made about its own claim path.
    const gone = fakeDb({ answers: approveAnswers({}), updateReturns: { [ACCOUNTS]: [] } });
    await expect(approve(gone)).resolves.toEqual({ ok: false, code: "subject_inactive" });
    expect(gone.log.at(-1)).toBe("rollback");
    expect(gone.inserts).toEqual([]);

    const raced = fakeDb({ answers: approveAnswers({}), updateReturns: { [PROPOSALS]: [] } });
    await expect(approve(raced)).resolves.toEqual({ ok: false, code: "already_decided" });
    expect(raced.log.at(-1)).toBe("rollback");
    expect(raced.inserts).toEqual([]);
  });

  it("rolls the role back when the audit chain refuses the entry", async () => {
    // One transaction or neither: a policy approval with no entry is a gap an operator can see,
    // but a rights change with no record of it is an untraceable operator. There is therefore no
    // `unlogged` outcome in this writer at all.
    const fake = fakeDb({ answers: approveAnswers({}), failAt: `insert:${EVENTS}` });
    await expect(approve(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toContain(`update:${ACCOUNTS}`);
    expect(fake.log.at(-1)).toBe("rollback");
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a proposal this build cannot read both sides of", async () => {
    for (const [fromRoles, toRoles] of [
      [["wizard"], ["admin"]],
      [["operator"], ["wizard"]],
      [[], ["admin"]],
      ["operator", ["admin"]],
    ]) {
      const fake = fakeDb({
        answers: approveAnswers({
          proposal: [
            { proposerSub: ADMIN, subjectSub: MEMBER, fromRoles, toRoles, state: "pending" },
          ],
          skipSubject: true,
        }),
      });
      await expect(approve(fake), JSON.stringify([fromRoles, toRoles])).resolves.toEqual({
        ok: false,
        code: "unavailable",
      });
      expect(fake.updates).toEqual([]);
    }
  });

  it("answers `unavailable` for a clock that did not answer as asked", async () => {
    for (const clock of [Number.NaN, Infinity, -1, 1.5]) {
      const fake = fakeDb({});
      await expect(
        approveRoleChange(
          { db: fake.db, clock: () => clock },
          { actorSub: OTHER_ADMIN, actorRoles: ["admin"], proposalId: PROPOSAL },
        ),
        String(clock),
      ).resolves.toEqual({ ok: false, code: "unavailable" });
      expect(fake.log, String(clock)).toEqual([]);
    }
  });
});

describe("withdrawing a role change", () => {
  function cancelAnswers(options: {
    readonly actor?: readonly Row[];
    readonly proposal?: readonly Row[];
  }): readonly Answer[] {
    return [
      answer(operatorMemberships, options.actor ?? [ADMIN_ROW]),
      answer(roleChangeProposals, options.proposal ?? [{ subjectSub: MEMBER, state: "pending" }]),
    ];
  }

  it("withdraws it without touching the chain, and says whose proposal it was", async () => {
    const fake = fakeDb({ answers: cancelAnswers({}) });
    await expect(cancel(fake)).resolves.toEqual({ ok: true, subjectSub: MEMBER });
    // No entry, because no event kind exists for a withdrawal — so no chain lock either, and two
    // statements before the first read rather than three. `cancelled_by` is the only record.
    expect(fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      `select:${ACCOUNTS}`,
      `select:${PROPOSALS}`,
      `update:${PROPOSALS}`,
      "commit",
    ]);
    expect(fake.inserts).toEqual([]);
    expect(fake.updates).toEqual([
      {
        table: PROPOSALS,
        values: { state: "cancelled", cancelledBy: OTHER_ADMIN, decidedAt: new Date(NOW) },
      },
    ]);
  });

  it("refuses the person it is about, who would otherwise hold a veto", async () => {
    // A demotion its own subject could withdraw is four eyes defeated by the simpler of the two
    // buttons: one admin would keep `admin` indefinitely against another admin's proposal.
    const fake = fakeDb({
      answers: cancelAnswers({ proposal: [{ subjectSub: OTHER_ADMIN, state: "pending" }] }),
    });
    await expect(cancel(fake)).resolves.toEqual({ ok: false, code: "subject" });
    expect(fake.updates).toEqual([]);
  });

  it("lets the proposer withdraw their own, which is why the CHECK covers approval only", async () => {
    const fake = fakeDb({ answers: cancelAnswers({}) });
    await expect(cancel(fake, { actorSub: ADMIN })).resolves.toEqual({
      ok: true,
      subjectSub: MEMBER,
    });
    expect(fake.updates[0]?.values["cancelledBy"]).toBe(ADMIN);
  });

  it("refuses a non-admin, a malformed id, a decided proposal and one it does not hold", async () => {
    const gated = fakeDb({});
    await expect(cancel(gated, { actorRoles: ["operator"] })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    await expect(cancel(gated, { proposalId: "nope" })).resolves.toEqual({
      ok: false,
      code: "not_found",
    });
    expect(gated.log).toEqual([]);

    const decided = fakeDb({
      answers: cancelAnswers({ proposal: [{ subjectSub: MEMBER, state: "approved" }] }),
    });
    await expect(cancel(decided)).resolves.toEqual({ ok: false, code: "already_decided" });
    expect(decided.updates).toEqual([]);

    const missing = fakeDb({ answers: cancelAnswers({ proposal: [] }) });
    await expect(cancel(missing)).resolves.toEqual({ ok: false, code: "not_found" });

    const raced = fakeDb({ answers: cancelAnswers({}), updateReturns: { [PROPOSALS]: [] } });
    await expect(cancel(raced)).resolves.toEqual({ ok: false, code: "already_decided" });
  });

  it("refuses an actor the register no longer knows as an active admin", async () => {
    for (const actor of [
      [{ active: false, roles: ["admin"] }],
      [{ active: true, roles: [] }],
      [],
    ]) {
      const fake = fakeDb({ answers: [answer(operatorMemberships, actor)] });
      await expect(cancel(fake), JSON.stringify(actor)).resolves.toEqual({
        ok: false,
        code: "forbidden",
      });
      expect(fake.updates, JSON.stringify(actor)).toEqual([]);
    }
  });
});

describe("the three writers as a whole", () => {
  it("never throws, whatever the register does", async () => {
    const error = Object.assign(new Error("boom: insert into operator_accounts values ($1)"), {
      code: "42501",
    });
    for (const failAt of [`select:${ACCOUNTS}`, `select:${PROPOSALS}`, `insert:${PROPOSALS}`]) {
      const fake = fakeDb({ answers: proposeAnswers({}), failAt, error });
      await expect(propose(fake), failAt).resolves.toEqual({ ok: false, code: "unavailable" });
    }
    for (const failAt of [`select:${ACCOUNTS}`, `select:${PROPOSALS}`, `insert:${EVENTS}`]) {
      const fake = fakeDb({ answers: approveAnswers({}), failAt, error });
      await expect(approve(fake), failAt).resolves.toEqual({ ok: false, code: "unavailable" });
    }
    const broken = {
      transaction: () => Promise.reject(error),
      execute: () => Promise.reject(error),
    } as unknown as Fake["db"];
    await expect(
      proposeRoleChange(
        { db: broken, clock: () => NOW, random: fixedRandom(0) },
        {
          actorSub: ADMIN,
          actorRoles: ["admin"],
          subjectSub: MEMBER,
          change: "grant",
          remaining: undefined,
        },
      ),
    ).resolves.toEqual({ ok: false, code: "unavailable" });
    await expect(
      approveRoleChange(
        { db: broken, clock: () => NOW },
        { actorSub: OTHER_ADMIN, actorRoles: ["admin"], proposalId: PROPOSAL },
      ),
    ).resolves.toEqual({ ok: false, code: "unavailable" });
    await expect(
      cancelRoleChange(
        { db: broken, clock: () => NOW },
        { actorSub: OTHER_ADMIN, actorRoles: ["admin"], proposalId: PROPOSAL },
      ),
    ).resolves.toEqual({ ok: false, code: "unavailable" });
  });

  it("carries no address, no id and no role out of a refusal", async () => {
    // A `DrizzleQueryError` carries the SQL and its bound parameters, which here means two
    // addresses, so the error is never part of a result.
    const error = new Error(`insert into x values ('${MEMBER}', '${PROPOSAL}')`);
    const fake = fakeDb({ answers: approveAnswers({}), failAt: `insert:${EVENTS}`, error });
    const result = await approve(fake);
    const text = JSON.stringify(result);
    for (const secret of [ADMIN, OTHER_ADMIN, MEMBER, PROPOSAL, "admin", "insert"]) {
      expect(text, secret).not.toContain(secret);
    }
    expect(result).toEqual({ ok: false, code: "unavailable" });
  });

  it("says in one line what went wrong, and never the message", () => {
    // The step and the SQLSTATE are enough to tell a permissions problem from a timeout; the text
    // would be the statement and its parameters.
    expect(SOURCE).toContain("process.stderr.write");
    expect(SOURCE).toContain("role_change_unavailable");
    expect(SOURCE).toContain("sqlStateOf(error)");
    expect(SOURCE).not.toMatch(/stderr\.write\([^)]*\berror\b[^)]*message/);
  });

  it("keeps the order of each writer where the comments say it is", () => {
    // Structural, because an order is not visible in a result: a gate moved below a read would
    // still answer `forbidden`, and the fake would be the only witness.
    const propose = SOURCE.slice(SOURCE.indexOf("export async function proposeRoleChange"));
    const gate = propose.indexOf('actorRoles.includes("admin")');
    const canonical = propose.indexOf("canonicalSubject(");
    const transaction = propose.indexOf("db.transaction(");
    expect(gate).toBeGreaterThan(-1);
    expect(gate).toBeLessThan(canonical);
    expect(canonical).toBeLessThan(transaction);
    // A proposal appends no entry, so it does not take the lock that serialises every audit write
    // in the deployment; an approval does, first.
    expect(propose.slice(0, propose.indexOf("export async function"))).not.toContain(
      "beginChainWrite",
    );
    const approveBody = SOURCE.slice(
      SOURCE.indexOf("export async function approveRoleChange"),
      SOURCE.indexOf("export type CancelRoleChangeResult"),
    );
    expect(approveBody).toContain("await beginChainWrite(tx)");
    expect(approveBody.indexOf("beginChainWrite")).toBeLessThan(approveBody.indexOf(".select("));
    // The role count is the deactivation path's function, called by both writers under each one's
    // own lock, so the two cannot drift apart.
    expect(SOURCE).toContain('import { otherActiveAdmins } from "./team-register"');
    expect(SOURCE).toContain("await otherActiveAdmins(tx, subject)");
    expect(SOURCE).toContain("await otherActiveAdmins(tx, proposal.subjectSub)");
    // One appender, declared once, for the operator half of the chain.
    expect(SOURCE).toContain('createTransactionalAuditAppender("operator")');
    expect(SOURCE).not.toContain("createOperatorAuditWriter");
    // Thrown, not returned: see the rollback test above.
    expect(SOURCE).toContain("throw new PostWriteRefusal");
  });
});
