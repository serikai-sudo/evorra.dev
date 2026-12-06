import { auditEvents, operatorMemberships } from "@mcpshield/db";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { deactivateMember, type DeactivateMemberResult } from "./team-register";

/**
 * Taking access away, with the register faked.
 *
 * The write itself is proved against a real register in `invite-claim.integration.test.ts`, which
 * is also where the audit payload is read back. What is pinned here is the reasoning: who is
 * refused and in which order, that nothing below the role gate touches the register, and — through
 * an ordered log of everything the fake was asked to do — that the chain lock comes before the
 * first read, that the entry is written inside the same transaction as the row, and that a refusal
 * decided after the row has changed rolls the whole thing back.
 */

const ADMIN = "admin@bank.example";
const OTHER_ADMIN = "second@bank.example";
const MEMBER = "member@bank.example";
const NOW = 1_700_000_000_000;

const SOURCE = readFileSync(new URL("./team-register.ts", import.meta.url), "utf8");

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
const EVENTS = tableName(auditEvents);

function answer(table: unknown, rows: readonly Row[]): Answer {
  return { table: tableName(table), rows };
}

type Fake = {
  readonly db: Parameters<typeof deactivateMember>[0]["db"];
  /** Everything the register was asked to do, in order, including raw statements. */
  readonly log: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
  readonly updates: { readonly table: string; readonly values: Row }[];
};

/**
 * Enough of drizzle for this writer. `execute` is logged as well as the queries, because the whole
 * point of the prologue is that it runs before the first SELECT, and a fake that swallowed it
 * could not tell the two orders apart.
 */
function fakeDb(options: {
  readonly answers?: readonly Answer[];
  readonly failAt?: string;
  readonly error?: Error;
  readonly updateReturns?: readonly Row[];
}): Fake {
  const queue = [...(options.answers ?? [])];
  const log: string[] = [];
  const inserts: { table: string; values: Row }[] = [];
  const updates: { table: string; values: Row }[] = [];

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
          returning: () => Promise.resolve(options.updateReturns ?? [{ sub: MEMBER }]),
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
  } as unknown as Parameters<typeof deactivateMember>[0]["db"];

  return { db, log, inserts, updates };
}

async function deactivate(
  fake: Fake,
  overrides: Partial<Parameters<typeof deactivateMember>[1]> = {},
): Promise<DeactivateMemberResult> {
  return deactivateMember(
    { db: fake.db, clock: () => NOW },
    { actorSub: ADMIN, actorRoles: ["admin"], sub: MEMBER, ...overrides },
  );
}

/** The actor's row, then the target's, then the chain head the appender reads. */
function answers(options: {
  readonly actor?: readonly Row[];
  readonly target?: readonly Row[];
  readonly admins?: readonly Row[];
}): readonly Answer[] {
  const queued: Answer[] = [
    answer(operatorMemberships, options.actor ?? [{ active: true, roles: ["admin"] }]),
    answer(operatorMemberships, options.target ?? [{ active: true, roles: ["operator"] }]),
  ];
  if (options.admins !== undefined) {
    queued.push(answer(operatorMemberships, options.admins));
  }
  queued.push(answer(auditEvents, []));
  return queued;
}

describe("deactivating a member", () => {
  it("writes the row and the entry in one transaction, in that order", async () => {
    const fake = fakeDb({ answers: answers({}) });
    await expect(deactivate(fake)).resolves.toEqual({ ok: true, sub: MEMBER });

    // Three statements before the first read: the two timeouts and the chain lock. The lock has to
    // be first, before any SELECT freezes this transaction's snapshot.
    expect(fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      "execute",
      `select:${ACCOUNTS}`,
      `select:${ACCOUNTS}`,
      `update:${ACCOUNTS}`,
      "execute",
      `select:${EVENTS}`,
      "execute",
      `insert:${EVENTS}`,
      "commit",
    ]);
  });

  it("changes `active` and nothing else", async () => {
    const fake = fakeDb({ answers: answers({}) });
    await deactivate(fake);
    // Exhaustive: the `0006` guard raises on a change to any other column, so a second key here
    // would abort the whole transaction on a real register.
    expect(fake.updates).toHaveLength(1);
    expect(fake.updates[0]?.values).toEqual({ active: false });
  });

  it("records who did it and whose account it was, and no roles", async () => {
    const fake = fakeDb({ answers: answers({}) });
    await deactivate(fake);
    const payload = fake.inserts[0]?.values;
    expect(payload?.["eventType"]).toBe("operator_deactivated");
    expect(payload?.["toolName"]).toBeNull();
    expect(JSON.stringify(payload?.["payload"])).toContain(ADMIN);
    expect(JSON.stringify(payload?.["payload"])).toContain(MEMBER);
    // `operator_deactivated` carries no roles, and `buildOperatorEvent` throws if one is passed.
    expect(JSON.stringify(payload?.["payload"])).not.toContain("roles");
  });

  it("refuses a caller whose session is not an admin's, and asks the register nothing", async () => {
    const fake = fakeDb({});
    await expect(deactivate(fake, { actorRoles: ["operator"] })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    expect(fake.log).toEqual([]);
  });

  it("refuses an address it could not hold, and asks the register nothing", async () => {
    for (const sub of ["", "nobody", "two@@bank.example", 7, null, undefined, { sub: MEMBER }]) {
      const fake = fakeDb({});
      await expect(deactivate(fake, { sub }), JSON.stringify(sub)).resolves.toEqual({
        ok: false,
        code: "invalid_sub",
      });
      expect(fake.log, JSON.stringify(sub)).toEqual([]);
    }
  });

  it("refuses the actor's own account, in either spelling, and asks the register nothing", async () => {
    for (const sub of [ADMIN, ADMIN.toUpperCase(), ` ${ADMIN} `]) {
      const fake = fakeDb({});
      await expect(deactivate(fake, { sub }), sub).resolves.toEqual({ ok: false, code: "self" });
      // Both sides go through `canonicalSubject` first, so a second spelling of one person is not
      // a way past this.
      expect(fake.log, sub).toEqual([]);
    }
  });

  it("refuses an actor the register no longer knows as an active admin, and writes nothing", async () => {
    for (const actor of [
      [{ active: false, roles: ["admin"] }],
      [{ active: true, roles: ["operator"] }],
      [],
    ]) {
      const fake = fakeDb({ answers: [answer(operatorMemberships, actor)] });
      await expect(deactivate(fake), JSON.stringify(actor)).resolves.toEqual({
        ok: false,
        code: "forbidden",
      });
      // Committing a transaction that wrote nothing is correct; what must never happen is an
      // update followed by a commit on a refusal.
      expect(fake.updates, JSON.stringify(actor)).toEqual([]);
      expect(fake.inserts, JSON.stringify(actor)).toEqual([]);
      expect(fake.log.at(-1), JSON.stringify(actor)).toBe("commit");
    }
  });

  it("refuses an account the register does not hold, and one already deactivated", async () => {
    const missing = fakeDb({ answers: answers({ target: [] }) });
    await expect(deactivate(missing)).resolves.toEqual({ ok: false, code: "not_found" });
    expect(missing.updates).toEqual([]);

    const already = fakeDb({ answers: answers({ target: [{ active: false, roles: [] }] }) });
    await expect(deactivate(already)).resolves.toEqual({ ok: false, code: "already_inactive" });
    expect(already.updates).toEqual([]);
  });

  it("counts the admins that would remain before it writes, and only for an admin", async () => {
    const admin = fakeDb({
      answers: answers({ target: [{ active: true, roles: ["admin"] }], admins: [{ others: 1 }] }),
    });
    await expect(deactivate(admin, { sub: OTHER_ADMIN })).resolves.toEqual({
      ok: true,
      sub: OTHER_ADMIN,
    });
    const countIndex = admin.log.indexOf(`select:${ACCOUNTS}`, 6);
    expect(countIndex).toBeGreaterThan(-1);
    expect(admin.log.indexOf(`update:${ACCOUNTS}`)).toBeGreaterThan(countIndex);

    // A member who is not an admin is not counted for at all.
    const plain = fakeDb({ answers: answers({}) });
    await deactivate(plain);
    expect(plain.log.filter((entry) => entry === `select:${ACCOUNTS}`)).toHaveLength(2);
  });

  it("refuses when no admin would remain, and writes nothing", async () => {
    // Unreachable through the screen, because the actor is an active admin and is not the target,
    // so at least one always remains. It is here for the writer that will be able to take `admin`
    // away, and the behaviour is pinned rather than assumed.
    const fake = fakeDb({
      answers: answers({ target: [{ active: true, roles: ["admin"] }], admins: [{ others: 0 }] }),
    });
    await expect(deactivate(fake, { sub: OTHER_ADMIN })).resolves.toEqual({
      ok: false,
      code: "last_admin",
    });
    expect(fake.updates).toEqual([]);
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a count it cannot read rather than removing the last admin", async () => {
    for (const admins of [[], [{ others: "two" }], [{ others: Number.NaN }], [{}]]) {
      const fake = fakeDb({
        answers: answers({ target: [{ active: true, roles: ["admin"] }], admins }),
      });
      await expect(deactivate(fake, { sub: OTHER_ADMIN }), JSON.stringify(admins)).resolves.toEqual(
        { ok: false, code: "unavailable" },
      );
      expect(fake.updates, JSON.stringify(admins)).toEqual([]);
    }
  });

  it("rolls back when the row was changed by somebody else first", async () => {
    const fake = fakeDb({ answers: answers({}), updateReturns: [] });
    await expect(deactivate(fake)).resolves.toEqual({ ok: false, code: "already_inactive" });
    // Thrown rather than returned: a `return` after the update would commit it and then report
    // that nothing happened.
    expect(fake.log.at(-1)).toBe("rollback");
    expect(fake.inserts).toEqual([]);
  });

  it("rolls the row back when the chain refuses the entry", async () => {
    // The atomicity requirement. An account whose rights changed with no record of it is not a
    // gap somebody can see and report, it is an untraceable operator.
    const fake = fakeDb({
      answers: answers({}),
      failAt: `insert:${EVENTS}`,
      error: new Error("chain refused"),
    });
    await expect(deactivate(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log.at(-1)).toBe("rollback");
    expect(fake.inserts).toEqual([]);
  });

  it("never throws, and never answers with a clock it cannot use", async () => {
    for (const clock of [
      () => Number.NaN,
      () => -1,
      () => 1.5,
      () => 9e15,
      (): number => {
        throw new Error("no clock");
      },
    ]) {
      const fake = fakeDb({});
      await expect(
        deactivateMember(
          { db: fake.db, clock },
          { actorSub: ADMIN, actorRoles: ["admin"], sub: MEMBER },
        ),
      ).resolves.toEqual({ ok: false, code: "unavailable" });
      expect(fake.log).toEqual([]);
    }
  });

  it("puts no value on stderr beyond a step and a SQLSTATE", () => {
    expect(SOURCE).not.toMatch(/console\./u);
    // One line, and the only things interpolated into it are a literal step and the five-character
    // SQLSTATE: a `DrizzleQueryError` message carries the SQL and its bound parameters.
    expect(SOURCE).toMatch(
      /team_unavailable: true, step, sqlstate: sqlStateOf\(error\) \?\? null/u,
    );
    expect(SOURCE).not.toMatch(/stderr[\s\S]{0,200}\berror\.message\b/u);
  });

  it("holds the decisions this fake cannot tell apart, in its source", () => {
    const body = SOURCE.slice(SOURCE.indexOf("export async function deactivateMember"));
    // The lock is the first statement of the transaction, and the ordered log above proves three
    // statements precede the first read — but not that the third of them is the lock.
    expect(body).toMatch(/transaction\(\s*async \(tx\)[^{]*\{\s*await beginChainWrite\(tx\)/u);
    expect(body).toMatch(/isolationLevel: "serializable"/u);
    // The count is asked of the shared function, with the target as the excluded row: counting the
    // target would answer "would any admin remain" with the admin being removed. The exclusion
    // itself is pinned on `otherActiveAdmins` below, which is where it now lives — the demotion
    // writer in `./role-change-register` asks the same question, and two copies of it could drift.
    expect(body).toMatch(/await otherActiveAdmins\(tx, sub\)/u);
    // Canonicalised before the transaction opens: holding the lock that serialises every audit
    // write in the deployment while refusing input would be the wrong thing to do with it.
    expect(body.indexOf("canonicalSubject(")).toBeLessThan(body.indexOf("db.transaction("));
    // The transactional appender, never the one that opens a transaction of its own and would
    // then wait on the lock this transaction holds.
    expect(SOURCE).toMatch(/createTransactionalAuditAppender\("operator"\)/u);
    expect(SOURCE).not.toMatch(/createOperatorAuditWriter/u);
  });

  it("counts other active admins against the column, excluding the named row", () => {
    const body = SOURCE.slice(SOURCE.indexOf("export async function otherActiveAdmins"));
    // Exported and taking a transaction, not a database: the question is only worth asking under
    // the caller's lock, between the read that found the target and the write that changes it.
    expect(body).toMatch(/tx: DatabaseTransaction/u);
    expect(body).toMatch(/ne\(operatorMemberships\.sub, excluding\)/u);
    expect(body).toMatch(/eq\(operatorMemberships\.active, true\)/u);
    // Against the jsonb column itself, so a row whose roles this build cannot read still counts as
    // the admin the database says it is.
    expect(body).toMatch(/roles\} @> '\["admin"\]'::jsonb/u);
    // A count that cannot be read is `undefined`, never zero: zero is a licence to remove the last
    // admin, and the two callers both treat `undefined` as "the register did not answer".
    expect(body).toMatch(/Number\.isSafeInteger\(others\) \? others : undefined/u);
  });
});
