import { auditEvents, operatorAccounts, operatorMemberships, operatorInvites } from "@mcpshield/db";
import {
  createIdentityKeyPairFromKeys,
  decodeBase32,
  type IdentityVerifier,
  type PasswordHashResult,
} from "@mcpshield/identity";
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";

import { mintClaimTotpEnvelope } from "./claim-totp";
import {
  claimInvite,
  createInvite,
  hashInviteToken,
  INVITE_TTL_MS,
  newInviteToken,
  readPendingInvite,
  type ClaimInviteDeps,
  type ClaimInviteResult,
  type CreateInviteDeps,
  type CreateInviteResult,
} from "./invite-link";

/**
 * The invitation and the claim, with the register faked.
 *
 * The writes themselves are proved against a real register in `invite-claim.integration.test.ts`,
 * which is also where the audit payload is read back. What is pinned here is the reasoning: who is
 * refused and in which order, that nothing below the role gate touches the register, that a link
 * is a secret this module hands back exactly once, and — through an ordered log of everything the
 * fake was asked to do — that the audit record is written inside the same transaction as the row.
 */

const ADMIN = "admin@bank.example";
const INVITEE = "new@bank.example";
const NOW = 1_700_000_000_000;

/** The code an authenticator would show, from RFC 6238 rather than from the code under test. */
function totpCodeFor(secretBase32: string, nowMs: number): string {
  const secret = decodeBase32(secretBase32);
  if (secret === undefined) {
    throw new Error("not base32");
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1_000 / 30)));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7f_ff_ff_ff) % 1_000_000).padStart(6, "0");
}

type Row = Record<string, unknown>;

/** One queued answer, labelled with the table it belongs to so a reordering cannot pass. */
type Answer = { readonly table: string; readonly rows: readonly Row[] };

function answer(table: { readonly _: unknown }, rows: readonly Row[]): Answer {
  return { table: tableName(table), rows };
}

function tableName(table: unknown): string {
  const symbols = Object.getOwnPropertySymbols(table);
  for (const symbol of symbols) {
    if (symbol.description?.includes("Name") === true) {
      const value: unknown = (table as Record<symbol, unknown>)[symbol];
      if (typeof value === "string") {
        return value;
      }
    }
  }
  throw new Error("not a table");
}

const INVITES = tableName(operatorInvites);
const MEMBERS = tableName(operatorMemberships);
const ACCOUNTS = tableName(operatorAccounts);
const EVENTS = tableName(auditEvents);

/** Reads an answer that the audit appender's own head query will consume. */
function head(): Answer {
  return { table: EVENTS, rows: [] };
}

type Fake = {
  readonly db: CreateInviteDeps["db"];
  /** Everything the register was asked to do, in order. */
  readonly log: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
  readonly updates: { readonly table: string; readonly values: Row }[];
};

/**
 * Enough of drizzle for these two writers. Answers are queued in the order the code asks for them
 * and each is labelled with its table, so a query that moved produces a failure that names it
 * rather than a silently wrong row.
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

  const selector = (): unknown => ({
    from: (table: unknown) => {
      const rows = take(table);
      const builder = {
        where: () => builder,
        orderBy: () => builder,
        limit: () => builder,
        for: () => builder,
        then: (resolve: (value: readonly Row[]) => unknown) => Promise.resolve(rows).then(resolve),
      };
      return builder;
    },
  });

  const writer = (): Record<string, unknown> => ({
    execute: () => Promise.resolve({ rows: [{ ms: String(NOW) }] }),
    select: selector,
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
          returning: () => Promise.resolve(options.updateReturns ?? [{ id: "inv_x" }]),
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
  } as unknown as CreateInviteDeps["db"];

  return { db, log, inserts, updates };
}

function fixedRandom(byte: number): (bytes: number) => Uint8Array {
  return (bytes) => new Uint8Array(bytes).fill(byte);
}

function createDeps(fake: Fake, random = fixedRandom(3)): CreateInviteDeps {
  return { db: fake.db, clock: () => NOW, random };
}

async function invite(
  fake: Fake,
  overrides: Partial<Parameters<typeof createInvite>[1]> = {},
): Promise<CreateInviteResult> {
  return createInvite(createDeps(fake), {
    actorSub: ADMIN,
    actorRoles: ["admin"],
    email: INVITEE,
    role: "reviewer",
    ...overrides,
  });
}

/** The answers a successful invitation consumes, in order. */
function inviteAnswers(
  pending: readonly Row[] = [],
  actorActive = true,
  accountRows: readonly Row[] = [],
): readonly Answer[] {
  return [
    answer(
      operatorMemberships,
      actorActive ? [{ active: true, roles: ["admin"] }] : [{ active: false }],
    ),
    answer(operatorMemberships, accountRows),
    answer(operatorInvites, pending),
    head(),
  ];
}

describe("invite token", () => {
  it("hashes the token it issues, and nothing else", () => {
    const minted = newInviteToken(fixedRandom(5));
    if (minted === undefined) {
      throw new Error("not minted");
    }
    expect(minted.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(minted.tokenHash).toHaveLength(32);
    expect(hashInviteToken(minted.token)?.equals(minted.tokenHash)).toBe(true);
    // The stored hash is of the token as it travels, so lookup cannot disagree with minting.
    expect(minted.tokenHash.toString("hex")).toBe(
      createHash("sha256").update(minted.token, "ascii").digest("hex"),
    );
  });

  it("answers nothing for a token it could not have issued, and never throws", () => {
    const cases: readonly unknown[] = [
      undefined,
      null,
      0,
      "",
      "short",
      "x".repeat(42),
      "x".repeat(44),
      `${"x".repeat(42)}=`,
      `${"x".repeat(42)}+`,
      `${"x".repeat(42)}/`,
      { toString: () => "x".repeat(43) },
      "x".repeat(43).concat("\n"),
    ];
    for (const [index, token] of cases.entries()) {
      expect(hashInviteToken(token), `case ${String(index)}`).toBeUndefined();
    }
  });

  it("mints nothing from a random source that answers with the wrong amount", () => {
    expect(newInviteToken(() => new Uint8Array(8))).toBeUndefined();
    expect(newInviteToken(() => new Uint8Array(64))).toBeUndefined();
  });

  it("is deterministic given its source, and different sources differ", () => {
    const first = newInviteToken(fixedRandom(5));
    expect(newInviteToken(fixedRandom(5))).toEqual(first);
    expect(newInviteToken(fixedRandom(6))?.token).not.toBe(first?.token);
  });

  it("issues a token a real random source produces 1000 times without collision", () => {
    const seen = new Set<string>();
    for (let index = 0; index < 1_000; index += 1) {
      const minted = newInviteToken(randomBytes);
      expect(minted).not.toBeUndefined();
      seen.add(minted?.token ?? "");
    }
    expect(seen.size).toBe(1_000);
  });
});

describe("createInvite", () => {
  it("refuses anyone who is not an admin, before touching the register", async () => {
    for (const roles of [[], ["reviewer"], ["operator"], ["operator", "reviewer"], ["Admin"]]) {
      const fake = fakeDb({});
      expect(await invite(fake, { actorRoles: roles }), roles.join("+")).toEqual({
        ok: false,
        code: "forbidden",
      });
      // Nothing at all: not a read, not a transaction. A reviewer pressing a button they should
      // not have must not learn whether the register is up.
      expect(fake.log).toEqual([]);
    }
  });

  it("refuses a role an invitation may not grant, admin first among them", async () => {
    for (const role of ["admin", "owner", "", "reviewer ", "REVIEWER", null, 1, ["reviewer"]]) {
      const fake = fakeDb({});
      expect(await invite(fake, { role }), String(role)).toEqual({
        ok: false,
        code: "invalid_role",
      });
      expect(fake.log).toEqual([]);
    }
  });

  it("refuses an address that could not make a legal row", async () => {
    const addresses: readonly unknown[] = [
      "",
      "not-an-address",
      "a@b",
      "a@@b.c",
      "a b@c.de",
      null,
      42,
      {},
    ];
    for (const [index, email] of addresses.entries()) {
      const label = `address ${String(index)}`;
      const fake = fakeDb({});
      expect(await invite(fake, { email }), label).toEqual({
        ok: false,
        code: "invalid_email",
      });
      expect(fake.log, label).toEqual([]);
    }
  });

  it("writes the row and its audit record inside one transaction", async () => {
    const fake = fakeDb({ answers: inviteAnswers() });
    const result = await invite(fake);
    expect(result.ok).toBe(true);
    // The whole point of the transactional appender: the audit row is written before the commit,
    // so an invitation cannot exist without a record of who issued it.
    expect(fake.log).toEqual([
      "begin",
      `select:${MEMBERS}`,
      `select:${MEMBERS}`,
      `select:${INVITES}`,
      `insert:${INVITES}`,
      `select:${EVENTS}`,
      `insert:${EVENTS}`,
      "commit",
    ]);
    const invited = fake.inserts.find((entry) => entry.table === INVITES)?.values;
    expect(invited).toMatchObject({
      sub: INVITEE,
      roles: ["reviewer"],
      invitedBy: ADMIN,
      state: "pending",
    });
    expect(invited?.["id"]).toMatch(/^inv_[A-Za-z0-9_-]{22}$/);
    expect(invited?.["expiresAt"]).toEqual(new Date(NOW + INVITE_TTL_MS));
    expect(fake.inserts.find((entry) => entry.table === EVENTS)?.values).toMatchObject({
      eventType: "operator_invited",
      toolName: null,
    });
  });

  it("stores the hash and hands back the token exactly once", async () => {
    const fake = fakeDb({ answers: inviteAnswers() });
    const result = await invite(fake);
    if (!result.ok) {
      throw new Error(result.code);
    }
    const stored = fake.inserts.find((entry) => entry.table === INVITES)?.values;
    const hash = stored?.["tokenHash"];
    expect(Buffer.isBuffer(hash)).toBe(true);
    expect(hashInviteToken(result.token)?.equals(hash as Buffer)).toBe(true);
    // The register holds the hash and the token appears in no column of it.
    expect(JSON.stringify(stored)).not.toContain(result.token);
  });

  it("honours the deployment's own lifetime", async () => {
    const fake = fakeDb({ answers: inviteAnswers() });
    const result = await createInvite(
      { ...createDeps(fake), ttlMs: 300_000 },
      { actorSub: ADMIN, actorRoles: ["admin"], email: INVITEE, role: "operator" },
    );
    expect(result.ok && result.expiresAt).toEqual(new Date(NOW + 300_000));
    expect(fake.inserts.find((entry) => entry.table === INVITES)?.values["roles"]).toEqual([
      "operator",
    ]);
  });

  it("refuses an admin the register has deactivated, under the same lock", async () => {
    const fake = fakeDb({ answers: [answer(operatorMemberships, [{ active: false }])] });
    expect(await invite(fake)).toEqual({ ok: false, code: "forbidden" });
    expect(fake.log).toEqual(["begin", `select:${MEMBERS}`, "commit"]);
    expect(fake.inserts).toEqual([]);
  });

  it("refuses an admin the register does not know at all", async () => {
    const fake = fakeDb({ answers: [answer(operatorMemberships, [])] });
    expect(await invite(fake)).toEqual({ ok: false, code: "forbidden" });
    expect(fake.inserts).toEqual([]);
  });

  it("refuses an address that is already an operator", async () => {
    const fake = fakeDb({
      answers: [
        answer(operatorMemberships, [{ active: true, roles: ["admin"] }]),
        answer(operatorMemberships, [{ sub: INVITEE }]),
      ],
    });
    expect(await invite(fake)).toEqual({ ok: false, code: "already_member" });
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a second invitation while one is still claimable", async () => {
    const fake = fakeDb({
      answers: inviteAnswers([{ id: "inv_old", expiresAt: new Date(NOW + 1_000) }]),
    });
    expect(await invite(fake)).toEqual({ ok: false, code: "pending_exists" });
    expect(fake.inserts).toEqual([]);
    expect(fake.updates).toEqual([]);
  });

  it("supersedes a lapsed invitation rather than blocking the address for good", async () => {
    const fake = fakeDb({
      answers: inviteAnswers([{ id: "inv_old", expiresAt: new Date(NOW - 1) }]),
    });
    const result = await invite(fake);
    expect(result.ok).toBe(true);
    // There is no revocation screen yet, so a lapsed row that kept the partial unique index
    // occupied would make the address uninvitable until somebody edited the database.
    expect(fake.updates).toEqual([{ table: INVITES, values: { state: "revoked" } }]);
    expect(fake.log).toContain(`update:${INVITES}`);
    expect(fake.log.indexOf(`update:${INVITES}`)).toBeLessThan(
      fake.log.indexOf(`insert:${INVITES}`),
    );
  });

  it("reads a duplicate as another admin having got there first", async () => {
    const duplicate = Object.assign(new Error("duplicate"), { code: "23505" });
    const fake = fakeDb({
      answers: inviteAnswers(),
      failAt: `insert:${INVITES}`,
      error: duplicate,
    });
    expect(await invite(fake)).toEqual({ ok: false, code: "pending_exists" });
    expect(fake.log).toContain("rollback");
  });

  it("reads every other failure as the register not having accepted it", async () => {
    for (const error of [
      Object.assign(new Error("check"), { code: "23514" }),
      Object.assign(new Error("fk"), { code: "23503" }),
      Object.assign(new Error("down"), { code: "57P01" }),
      new Error("no sqlstate"),
    ]) {
      const fake = fakeDb({ answers: inviteAnswers(), failAt: `insert:${INVITES}`, error });
      expect(await invite(fake), error.message).toEqual({
        ok: false,
        code: "unavailable",
      });
    }
  });

  it("writes nothing when its own clock or random source is unusable", async () => {
    const fake = fakeDb({ answers: inviteAnswers() });
    const base = { actorSub: ADMIN, actorRoles: ["admin"], email: INVITEE, role: "reviewer" };
    for (const clock of [
      (): number => Number.NaN,
      (): number => 0,
      (): number => -1,
      (): number => 1.5,
      (): number => {
        throw new Error("no clock");
      },
    ]) {
      expect(await createInvite({ db: fake.db, clock, random: fixedRandom(3) }, base)).toEqual({
        ok: false,
        code: "unavailable",
      });
    }
    expect(
      await createInvite({ db: fake.db, clock: () => NOW, random: () => new Uint8Array(1) }, base),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toEqual([]);
  });

  it("puts no secret and no address in any refusal", async () => {
    const fake = fakeDb({ answers: inviteAnswers([{ id: "x", expiresAt: new Date(NOW + 1) }]) });
    const refused = await invite(fake);
    expect(JSON.stringify(refused)).toBe('{"ok":false,"code":"pending_exists"}');
  });
});

describe("readPendingInvite", () => {
  it("names the invitation a link refers to, and returns no secret", async () => {
    const minted = newInviteToken(fixedRandom(5));
    const fake = fakeDb({
      answers: [
        answer(operatorInvites, [
          { sub: INVITEE, roles: ["reviewer"], expiresAt: new Date(NOW + 1_000) },
        ]),
      ],
    });
    const found = await readPendingInvite({ db: fake.db, clock: () => NOW }, minted?.token);
    expect(found).toEqual({
      sub: INVITEE,
      roles: ["reviewer"],
      tokenHash: minted?.tokenHash.toString("hex"),
    });
  });

  it("answers nothing for a lapsed row, a malformed link or a broken register", async () => {
    const minted = newInviteToken(fixedRandom(5));
    const lapsed = fakeDb({
      answers: [
        answer(operatorInvites, [
          { sub: INVITEE, roles: ["reviewer"], expiresAt: new Date(NOW - 1) },
        ]),
      ],
    });
    expect(
      await readPendingInvite({ db: lapsed.db, clock: () => NOW }, minted?.token),
    ).toBeUndefined();

    const absent = fakeDb({ answers: [answer(operatorInvites, [])] });
    expect(
      await readPendingInvite({ db: absent.db, clock: () => NOW }, minted?.token),
    ).toBeUndefined();

    const broken = fakeDb({ answers: [answer(operatorInvites, [])], failAt: `select:${INVITES}` });
    expect(
      await readPendingInvite({ db: broken.db, clock: () => NOW }, minted?.token),
    ).toBeUndefined();

    const fake = fakeDb({});
    expect(await readPendingInvite({ db: fake.db, clock: () => NOW }, "nope")).toBeUndefined();
    expect(fake.log).toEqual([]);
  });

  it("refuses a row whose roles the register should not have held", async () => {
    const minted = newInviteToken(fixedRandom(5));
    for (const roles of [["admin"], [], ["reviewer", "operator", "admin"], "reviewer", null]) {
      const fake = fakeDb({
        answers: [
          answer(operatorInvites, [{ sub: INVITEE, roles, expiresAt: new Date(NOW + 1_000) }]),
        ],
      });
      expect(
        await readPendingInvite({ db: fake.db, clock: () => NOW }, minted?.token),
        JSON.stringify(roles),
      ).toBeUndefined();
    }
  });
});

describe("claimInvite", () => {
  const key = ((): {
    readonly signer: Parameters<typeof mintClaimTotpEnvelope>[0]["signer"];
    readonly verifier: IdentityVerifier;
  } => {
    const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
    const keys = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
    if (!keys.ok) {
      throw new Error(keys.code);
    }
    return { signer: keys.signer, verifier: keys.verifier };
  })();

  /** scrypt at production cost would make this file slow; the record's shape is what matters. */
  const cheapHash = (password: unknown): PasswordHashResult =>
    typeof password === "string" && password.length >= 12
      ? {
          ok: true,
          encoded: `scrypt$1024$8$1$c2FsdA$${createHash("sha256").update(password).digest("base64url")}`,
        }
      : { ok: false, code: "invalid_password" };

  const secrets = {
    wrap: (secretBase32: unknown) => ({
      ok: true as const,
      wrapped: new Uint8Array(Buffer.from(`wrapped:${String(secretBase32)}`)),
    }),
    unwrap: () => ({ ok: false as const, code: "crypto_failed" as const }),
  };

  function claimDeps(fake: Fake, overrides: Partial<ClaimInviteDeps> = {}): ClaimInviteDeps {
    return {
      db: fake.db,
      clock: () => NOW,
      verifier: key.verifier,
      secrets,
      hashPassword: cheapHash,
      ...overrides,
    };
  }

  function enrolment(tokenHash: string, sub = INVITEE): { secret: string; envelope: string } {
    const minted = mintClaimTotpEnvelope({
      sub,
      tokenHash,
      now: NOW,
      signer: key.signer,
      random: fixedRandom(11),
    });
    if (!minted.ok) {
      throw new Error("not minted");
    }
    return { secret: minted.secret, envelope: minted.envelope };
  }

  /** The answers a successful claim consumes: the lookup, the locked row, and the chain head. */
  function claimAnswers(): readonly Answer[] {
    return [
      answer(operatorInvites, [
        { id: "inv_one", sub: INVITEE, roles: ["reviewer"], expiresAt: new Date(NOW + 1_000) },
      ]),
      answer(operatorInvites, [{ state: "pending", expiresAt: new Date(NOW + 1_000) }]),
      head(),
    ];
  }

  async function claim(
    fake: Fake,
    overrides: Partial<Parameters<typeof claimInvite>[1]> = {},
    deps: Partial<ClaimInviteDeps> = {},
  ): Promise<ClaimInviteResult> {
    const minted = newInviteToken(fixedRandom(5));
    const token = minted?.token ?? "";
    const enrolled = enrolment(minted?.tokenHash.toString("hex") ?? "");
    return claimInvite(claimDeps(fake, deps), {
      token,
      password: "a-long-enough-password",
      totpCode: totpCodeFor(enrolled.secret, NOW),
      envelope: enrolled.envelope,
      ...overrides,
    });
  }

  it("creates the account, spends the link and records the activation in one transaction", async () => {
    const fake = fakeDb({ answers: claimAnswers(), updateReturns: [{ id: "inv_one" }] });
    expect(await claim(fake)).toEqual({ ok: true, sub: INVITEE, roles: ["reviewer"] });
    expect(fake.log).toEqual([
      `select:${INVITES}`,
      "begin",
      `select:${INVITES}`,
      `insert:${ACCOUNTS}`,
      `insert:${MEMBERS}`,
      `update:${INVITES}`,
      `select:${EVENTS}`,
      `insert:${EVENTS}`,
      "commit",
    ]);
    const account = fake.inserts.find((entry) => entry.table === ACCOUNTS)?.values;
    expect(account).toMatchObject({
      sub: INVITEE,
      email: INVITEE,
      provider: "password",
      mfaRequired: true,
      roles: ["reviewer"],
      active: true,
    });
    expect(String(account?.["passwordHash"])).toMatch(/^scrypt\$/);
    // The seed is sealed to this address, so one account's blob cannot decrypt under another.
    expect(Buffer.from(account?.["totpSecret"] as Uint8Array).toString()).toContain("wrapped:");
    expect(fake.updates).toEqual([
      { table: INVITES, values: { state: "claimed", claimedAt: new Date(NOW) } },
    ]);
    expect(fake.inserts.find((entry) => entry.table === EVENTS)?.values).toMatchObject({
      eventType: "operator_activated",
      toolName: null,
    });
  });

  it("gives one answer for absent, lapsed and already claimed", async () => {
    const absent = fakeDb({ answers: [answer(operatorInvites, [])] });
    expect(await claim(absent)).toEqual({ ok: false, code: "invalid_or_expired" });

    const lapsed = fakeDb({
      answers: [
        answer(operatorInvites, [
          { id: "inv_one", sub: INVITEE, roles: ["reviewer"], expiresAt: new Date(NOW - 1) },
        ]),
      ],
    });
    expect(await claim(lapsed)).toEqual({ ok: false, code: "invalid_or_expired" });

    // Already spent: the lookup filters on `pending`, so a claimed link reads as absent.
    const spent = fakeDb({ answers: [answer(operatorInvites, [])] });
    expect(await claim(spent)).toEqual({ ok: false, code: "invalid_or_expired" });

    const malformed = fakeDb({});
    expect(await claim(malformed, { token: "nope" })).toEqual({
      ok: false,
      code: "invalid_or_expired",
    });
    expect(malformed.log).toEqual([]);
  });

  it("refuses an enrolment envelope that is not this invitation's", async () => {
    const minted = newInviteToken(fixedRandom(5));
    const token = minted?.token ?? "";
    const hash = minted?.tokenHash.toString("hex") ?? "";
    const other = newInviteToken(fixedRandom(6));
    const cases: readonly { readonly label: string; readonly envelope: unknown }[] = [
      { label: "absent", envelope: undefined },
      { label: "garbage", envelope: "a.b" },
      {
        label: "another invitation",
        envelope: enrolment(other?.tokenHash.toString("hex") ?? "").envelope,
      },
      { label: "another address", envelope: enrolment(hash, "someone@bank.example").envelope },
      { label: "lapsed", envelope: enrolment(hash).envelope },
    ];
    for (const { label, envelope } of cases) {
      const fake = fakeDb({ answers: claimAnswers() });
      const enrolled = enrolment(hash);
      const result = await claimInvite(
        claimDeps(fake, label === "lapsed" ? { clock: () => NOW + 1_000_000 } : {}),
        {
          token,
          password: "a-long-enough-password",
          totpCode: totpCodeFor(enrolled.secret, NOW),
          envelope,
        },
      );
      expect(result, label).toEqual({
        ok: false,
        code: label === "lapsed" ? "invalid_or_expired" : "invalid_enrollment",
      });
      expect(fake.inserts, label).toEqual([]);
    }
  });

  it("refuses a code that does not match the seed being enrolled", async () => {
    for (const code of ["000000", "12345", "1234567", "abcdef", "", null, 123_456]) {
      const fake = fakeDb({ answers: claimAnswers() });
      expect(await claim(fake, { totpCode: code }), String(code)).toEqual({
        ok: false,
        code: "totp_mismatch",
      });
      expect(fake.inserts).toEqual([]);
    }
  });

  it("refuses a password this console would not accept", async () => {
    for (const password of ["", "short", "elevenchar", "a".repeat(1_025), null, 12_345_678_901]) {
      const fake = fakeDb({ answers: claimAnswers() });
      expect(await claim(fake, { password }), String(password).slice(0, 12)).toEqual({
        ok: false,
        code: "weak_password",
      });
      expect(fake.inserts).toEqual([]);
    }
  });

  it("hashes and seals before opening the transaction", async () => {
    const order: string[] = [];
    const fake = fakeDb({ answers: claimAnswers() });
    const hashing = (password: unknown): PasswordHashResult => {
      order.push("hash");
      return cheapHash(password);
    };
    const sealing = {
      wrap: (secretBase32: unknown) => {
        order.push("wrap");
        return secrets.wrap(secretBase32);
      },
      unwrap: secrets.unwrap,
    };
    await claim(
      fake,
      {},
      {
        hashPassword: hashing,
        secrets: sealing as unknown as ClaimInviteDeps["secrets"],
      },
    );
    // scrypt is deliberately expensive and the chain lock serialises every audit write in the
    // deployment, so neither belongs inside the transaction.
    expect(order).toEqual(["hash", "wrap"]);
    expect(fake.log.indexOf("begin")).toBe(1);
  });

  it("refuses when a secret cannot be produced or sealed", async () => {
    const failingHash = fakeDb({ answers: claimAnswers() });
    expect(
      await claim(failingHash, {}, { hashPassword: () => ({ ok: false, code: "crypto_failed" }) }),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(failingHash.inserts).toEqual([]);

    const failingWrap = fakeDb({ answers: claimAnswers() });
    expect(
      await claim(
        failingWrap,
        {},
        {
          secrets: {
            wrap: () => ({ ok: false, code: "crypto_failed" }),
            unwrap: secrets.unwrap,
          } as unknown as ClaimInviteDeps["secrets"],
        },
      ),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(failingWrap.inserts).toEqual([]);
  });

  it("accepts an invitation for the signed-in subject without replacing credentials", async () => {
    const fake = fakeDb({ answers: claimAnswers(), updateReturns: [{ id: "inv_one" }] });
    expect(
      await claim(
        fake,
        { envelope: null, password: null, totpCode: null },
        { authenticatedSub: INVITEE },
      ),
    ).toEqual({ ok: true, sub: INVITEE, roles: ["reviewer"] });
    expect(fake.inserts.map((entry) => entry.table)).toEqual([MEMBERS, EVENTS]);
  });

  it("requires enrolment when the signed-in identity is different from the invited subject", async () => {
    const fake = fakeDb({ answers: claimAnswers() });
    expect(await claim(fake, { envelope: null }, { authenticatedSub: ADMIN })).toEqual({
      ok: false,
      code: "invalid_enrollment",
    });
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a link another submission spent while this one was in flight", async () => {
    const claimed = fakeDb({
      answers: [
        answer(operatorInvites, [
          { id: "inv_one", sub: INVITEE, roles: ["reviewer"], expiresAt: new Date(NOW + 1_000) },
        ]),
        answer(operatorInvites, [{ state: "claimed", expiresAt: new Date(NOW + 1_000) }]),
      ],
    });
    expect(await claim(claimed)).toEqual({ ok: false, code: "already_claimed" });
    expect(claimed.inserts).toEqual([]);

    // And if the update somehow affected no row, the account is not created either: an account
    // with a link still spendable would be a one-time link used twice.
    const noRow = fakeDb({ answers: claimAnswers(), updateReturns: [] });
    expect(await claim(noRow)).toEqual({ ok: false, code: "already_claimed" });
    expect(noRow.log).toContain("rollback");
  });

  it("reads a duplicate account as the address having been taken first", async () => {
    const duplicate = Object.assign(new Error("duplicate"), { code: "23505" });
    const fake = fakeDb({
      answers: claimAnswers(),
      failAt: `insert:${ACCOUNTS}`,
      error: duplicate,
    });
    expect(await claim(fake)).toEqual({ ok: false, code: "already_member" });
    expect(fake.log).toContain("rollback");
  });

  it("rolls the account back when the audit record cannot be written", async () => {
    const fake = fakeDb({
      answers: claimAnswers(),
      failAt: `insert:${EVENTS}`,
      error: Object.assign(new Error("chain down"), { code: "40001" }),
    });
    expect(await claim(fake)).toEqual({ ok: false, code: "unavailable" });
    // The account insert was recorded before the failure, and the rollback is what undoes it:
    // an account that can sign in with no record of being created must not survive.
    expect(fake.log).toEqual([
      `select:${INVITES}`,
      "begin",
      `select:${INVITES}`,
      `insert:${ACCOUNTS}`,
      `insert:${MEMBERS}`,
      `update:${INVITES}`,
      `select:${EVENTS}`,
      `insert:${EVENTS}`,
      "rollback",
    ]);
  });

  it("puts no secret in any answer", async () => {
    const fake = fakeDb({ answers: claimAnswers() });
    const ok = await claim(fake);
    expect(JSON.stringify(ok)).toBe('{"ok":true,"sub":"new@bank.example","roles":["reviewer"]}');
    const refused = await claim(fakeDb({ answers: claimAnswers() }), { totpCode: "000000" });
    expect(JSON.stringify(refused)).toBe('{"ok":false,"code":"totp_mismatch"}');
  });
});
