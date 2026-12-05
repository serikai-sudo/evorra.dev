import { createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { ACCOUNT_EVENT_KINDS, verifyAuditChain } from "@mcpshield/audit";
import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  operatorInvites,
  readDatabaseEnv,
  type Database,
} from "@mcpshield/db";
import {
  createIdentityKeyPairFromKeys,
  decodeBase32,
  unwrapTotpSecret,
  verifyPassword,
  wrapTotpSecret,
  type IdentitySigner,
  type IdentityVerifier,
  type OperatorSecretsPort,
} from "@mcpshield/identity";
import { and, asc, desc, eq, inArray, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { mintClaimTotpEnvelope } from "./claim-totp";
import {
  claimInvite,
  createInvite,
  newInviteToken,
  readPendingInvite,
  revokeInvite,
} from "./invite-link";
import { deactivateMember } from "./team-register";
import { accountActivity } from "./team-view";

/**
 * The invitation and the claim against a real register, on a throwaway database migrated with the
 * real migrations. Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 *
 * What only a real database can show: that both writes satisfy every CHECK of `operator_invites`
 * and `operator_accounts`; that the invitation and the activation land in the one audit chain, in
 * order, and that `verifyAuditChain` accepts it; that a link works exactly once; that `admin` is
 * refused by the schema and not only by the action; that the append-only guards hold; and — the
 * point of the whole feature — that the account the invitee created can be signed into with the
 * two secrets only they ever saw, neither of which the admin was shown.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const ADMIN = "admin@bank.example";
const OTHER_ADMIN = "admin2@bank.example";
const REVIEWER = "reviewer@bank.example";
/** A real key, so a sealed seed in a test is a sealed seed. */
const TOTP_KEY = new Uint8Array(32).fill(7).map((value, index) => (value + index) % 251);

function serverUrl(): string {
  if (existsSync(ROOT_ENV_FILE)) {
    process.loadEnvFile(ROOT_ENV_FILE);
  }
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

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

/**
 * What the database actually said. A `DrizzleQueryError` puts the SQL and its parameters in its
 * own message and carries the driver's error as its cause, so a test that wants the constraint
 * name has to walk the chain — which is also why no writer here reads an error's text.
 */
async function rejectionText(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
  } catch (error) {
    const parts: string[] = [];
    for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
      if (typeof current !== "object" || current === null) {
        break;
      }
      const message: unknown = Reflect.get(current, "message");
      if (typeof message === "string") {
        parts.push(message);
      }
      current = Reflect.get(current, "cause");
    }
    return parts.join(" | ");
  }
  throw new Error("expected a rejection");
}

let url: string | undefined;
let name: string | undefined;
let db: Database | undefined;
let close: (() => Promise<void>) | undefined;
let signer: IdentitySigner;
let verifier: IdentityVerifier;
let secrets: OperatorSecretsPort;

beforeAll(async () => {
  name = `cp_invite_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const target = new URL(serverUrl());
  target.pathname = `/${name}`;
  url = target.toString();

  const handle = createDatabase(url);
  db = handle.db;
  close = handle.close;
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  // `invited_by` is a foreign key, so an invitation cannot name somebody this deployment does not
  // know as an operator.
  for (const [sub, roles] of [
    [ADMIN, ["admin"]],
    [OTHER_ADMIN, ["admin"]],
    [REVIEWER, ["reviewer"]],
  ] as const) {
    await handle.db.insert(operatorAccounts).values({
      sub,
      email: sub,
      passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
      totpSecret: new Uint8Array(60).fill(1),
      roles: [...roles],
      active: true,
    });
  }

  const pair = generateKeyPairSync("ed25519");
  const keys = createIdentityKeyPairFromKeys({
    privateKey: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  if (!keys.ok) {
    throw new Error(keys.code);
  }
  signer = keys.signer;
  verifier = keys.verifier;
  // The port as the operator contour builds it from the deployment's key: the real wrap and the
  // real unwrap, so a sealed seed in this test is a sealed seed.
  secrets = {
    wrap: (secretBase32, accountSub) => wrapTotpSecret(secretBase32, TOTP_KEY, accountSub),
    unwrap: (wrapped, accountSub) => unwrapTotpSecret(wrapped, TOTP_KEY, accountSub),
  };
}, 120_000);

afterAll(async () => {
  await close?.();
  if (name !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  }
}, 60_000);

function database(): Database {
  if (db === undefined) {
    throw new Error("no database");
  }
  return db;
}

const NOW = 1_700_000_000_000;

function inviteDeps(now = NOW): Parameters<typeof createInvite>[0] {
  return { db: database(), clock: () => now, random: randomBytes };
}

function claimDeps(now = NOW): Parameters<typeof claimInvite>[0] {
  return { db: database(), clock: () => now, verifier, secrets };
}

/** Invites `email` and returns the link, failing loudly rather than returning a refusal. */
async function invite(email: string, role: "reviewer" | "operator" = "reviewer"): Promise<string> {
  const result = await createInvite(inviteDeps(), {
    actorSub: ADMIN,
    actorRoles: ["admin"],
    email,
    role,
  });
  if (!result.ok) {
    throw new Error(`invite refused: ${result.code}`);
  }
  return result.token;
}

/** The enrolment the claim page would mint for this link. */
function enrol(token: string, sub: string, now = NOW): { secret: string; envelope: string } {
  const hash = newInviteToken(() => Buffer.from(token, "base64url"));
  const minted = mintClaimTotpEnvelope({
    sub,
    tokenHash: hash?.tokenHash.toString("hex") ?? "",
    now,
    signer,
  });
  if (!minted.ok) {
    throw new Error("not minted");
  }
  return { secret: minted.secret, envelope: minted.envelope };
}

describe("invitation and claim, on a real register", () => {
  it("creates an account the invitee can sign into with secrets the admin never saw", async () => {
    const email = "zarina@bank.example";
    const token = await invite(email, "operator");

    // The claim page looks the link up, learns whose invitation it is, and mints the enrolment.
    const found = await readPendingInvite({ db: database(), clock: () => NOW }, token);
    expect(found).toMatchObject({ sub: email, roles: ["operator"] });
    const enrolment = enrol(token, email);
    const password = "chosen-by-the-invitee";

    const claimed = await claimInvite(claimDeps(), {
      token,
      password,
      totpCode: totpCodeFor(enrolment.secret, NOW),
      envelope: enrolment.envelope,
    });
    expect(claimed).toEqual({ ok: true, sub: email, roles: ["operator"] });

    const rows = await database()
      .select()
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));
    const account = rows[0];
    expect(account).toMatchObject({
      sub: email,
      email,
      provider: "password",
      mfaRequired: true,
      roles: ["operator"],
      active: true,
    });
    // The only thing that makes an enrolment real: the password the invitee chose verifies, and
    // the seed in the row is the one their authenticator holds.
    expect(verifyPassword(password, account?.passwordHash)).toBe(true);
    expect(verifyPassword("chosen-by-somebody-else", account?.passwordHash)).toBe(false);
    const unwrapped = secrets.unwrap(account?.totpSecret, email);
    expect(unwrapped.ok && unwrapped.secretBase32).toBe(enrolment.secret);

    // And the invitation is spent, with the two columns a claim is allowed to write.
    const invites = await database()
      .select()
      .from(operatorInvites)
      .where(eq(operatorInvites.sub, email));
    expect(invites[0]).toMatchObject({ state: "claimed", invitedBy: ADMIN });
    expect(invites[0]?.claimedAt).toEqual(new Date(NOW));
  });

  it("puts the invitation and the activation in the one chain, in order, and verifies", async () => {
    const email = "nurlan@bank.example";
    const token = await invite(email);
    const enrolment = enrol(token, email);
    expect(
      await claimInvite(claimDeps(), {
        token,
        password: "another-long-password",
        totpCode: totpCodeFor(enrolment.secret, NOW),
        envelope: enrolment.envelope,
      }),
    ).toMatchObject({ ok: true });

    const events = await database()
      .select({
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
        payload: auditEvents.payload,
      })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    const mine = events.filter((event) => JSON.stringify(event.payload).includes(email));
    expect(mine.map((event) => event.eventType)).toEqual([
      "operator_invited",
      "operator_activated",
    ]);
    // An operator action is not a tool call.
    expect(mine.every((event) => event.toolName === null)).toBe(true);

    const invited = mine[0]?.payload as Record<string, unknown>;
    expect(invited).toMatchObject({
      kind: "operator_invited",
      operatorSub: ADMIN,
      subjectSub: email,
      roles: ["reviewer"],
      outcome: "success",
    });
    // Self-activation: the invitee is both actor and subject, which is the whole point — nobody
    // else ever knew either secret.
    const activated = mine[1]?.payload as Record<string, unknown>;
    expect(activated).toMatchObject({
      kind: "operator_activated",
      operatorSub: email,
      subjectSub: email,
      roles: ["reviewer"],
    });
    // No secret in the trail: not the link, not the password, not the seed.
    const serialised = JSON.stringify(mine);
    expect(serialised).not.toContain(token);
    expect(serialised).not.toContain("another-long-password");
    expect(serialised).not.toContain(enrolment.secret);

    const report = await verifyAuditChain({ db: database() });
    expect(report.valid).toBe(true);
    expect(report.firstBreakAt).toBeUndefined();
  });

  it("works exactly once", async () => {
    const email = "aliya@bank.example";
    const token = await invite(email);
    const enrolment = enrol(token, email);
    const submit = async (): Promise<unknown> =>
      claimInvite(claimDeps(), {
        token,
        password: "first-and-only-password",
        totpCode: totpCodeFor(enrolment.secret, NOW),
        envelope: enrolment.envelope,
      });
    expect(await submit()).toMatchObject({ ok: true });
    // The second submission finds no claimable invitation, and says only that.
    expect(await submit()).toEqual({ ok: false, code: "invalid_or_expired" });
    const accounts = await database()
      .select({ sub: operatorAccounts.sub })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));
    expect(accounts).toHaveLength(1);
  });

  it("refuses a link past its lifetime, and the enrolment with it", async () => {
    const email = "bakyt@bank.example";
    const token = await invite(email);
    const later = NOW + 604_800_001;
    const enrolment = enrol(token, email, later);
    expect(
      await claimInvite(claimDeps(later), {
        token,
        password: "too-late-but-long-enough",
        totpCode: totpCodeFor(enrolment.secret, later),
        envelope: enrolment.envelope,
      }),
    ).toEqual({ ok: false, code: "invalid_or_expired" });
    expect(await readPendingInvite({ db: database(), clock: () => later }, token)).toBeUndefined();
    const accounts = await database()
      .select({ sub: operatorAccounts.sub })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));
    expect(accounts).toEqual([]);
  });

  it("refuses an address that is already an operator, and a second live invitation", async () => {
    expect(
      await createInvite(inviteDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        email: REVIEWER,
        role: "reviewer",
      }),
    ).toEqual({ ok: false, code: "already_member" });

    const email = "dana@bank.example";
    await invite(email);
    expect(
      await createInvite(inviteDeps(), {
        actorSub: OTHER_ADMIN,
        actorRoles: ["admin"],
        email,
        role: "reviewer",
      }),
    ).toEqual({ ok: false, code: "pending_exists" });
  });

  it("supersedes a lapsed invitation so the address does not stay uninvitable", async () => {
    const email = "erlan@bank.example";
    const first = await invite(email);
    // A week later, with the first one never claimed.
    const later = NOW + 604_800_001;
    const second = await createInvite(inviteDeps(later), {
      actorSub: ADMIN,
      actorRoles: ["admin"],
      email,
      role: "reviewer",
    });
    expect(second.ok).toBe(true);
    const rows = await database()
      .select({ state: operatorInvites.state })
      .from(operatorInvites)
      .where(eq(operatorInvites.sub, email))
      .orderBy(asc(operatorInvites.createdAt));
    expect(rows.map((row) => row.state).sort()).toEqual(["pending", "revoked"]);
    // The old link is dead; the new one works.
    const enrolment = enrol(second.ok ? second.token : "", email, later);
    expect(
      await claimInvite(claimDeps(later), {
        token: first,
        password: "the-old-link-is-dead",
        totpCode: totpCodeFor(enrolment.secret, later),
        envelope: enrolment.envelope,
      }),
    ).toEqual({ ok: false, code: "invalid_or_expired" });
  });

  it("refuses an enrolment envelope minted for another invitation", async () => {
    const mine = "gulnara@bank.example";
    const other = "ruslan@bank.example";
    const myToken = await invite(mine);
    const otherToken = await invite(other);
    const theirs = enrol(otherToken, other);
    expect(
      await claimInvite(claimDeps(), {
        token: myToken,
        password: "not-my-enrolment-at-all",
        totpCode: totpCodeFor(theirs.secret, NOW),
        envelope: theirs.envelope,
      }),
    ).toEqual({ ok: false, code: "invalid_enrollment" });
    expect(
      await database()
        .select({ sub: operatorAccounts.sub })
        .from(operatorAccounts)
        .where(eq(operatorAccounts.sub, mine)),
    ).toEqual([]);
  });

  it("leaves nothing behind when the account cannot be created", async () => {
    // An address invited and then taken by another path before the claim arrives: the account
    // insert fails, so the invitation must still be pending and the chain must not have grown.
    const email = "saule@bank.example";
    const token = await invite(email);
    await database()
      .insert(operatorAccounts)
      .values({
        sub: email,
        email,
        passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
        totpSecret: new Uint8Array(60).fill(2),
        roles: ["reviewer"],
        active: true,
      });
    const before = await database()
      .select({ count: sql<string>`count(*)` })
      .from(auditEvents);
    const enrolment = enrol(token, email);
    expect(
      await claimInvite(claimDeps(), {
        token,
        password: "this-will-not-land",
        totpCode: totpCodeFor(enrolment.secret, NOW),
        envelope: enrolment.envelope,
      }),
    ).toEqual({ ok: false, code: "already_member" });
    const after = await database()
      .select({ count: sql<string>`count(*)` })
      .from(auditEvents);
    // Atomic: no activation record for an activation that did not happen.
    expect(after[0]?.count).toBe(before[0]?.count);
    const rows = await database()
      .select({ state: operatorInvites.state })
      .from(operatorInvites)
      .where(eq(operatorInvites.sub, email));
    expect(rows[0]?.state).toBe("pending");
  });

  it("refuses `admin` in the schema, not only in the action", async () => {
    const email = "ermek@bank.example";
    const refusal = await rejectionText(async () =>
      database()
        .insert(operatorInvites)
        .values({
          id: "inv_AAAAAAAAAAAAAAAAAAAAAA",
          sub: email,
          roles: ["admin"],
          tokenHash: new Uint8Array(32).fill(3),
          invitedBy: ADMIN,
          state: "pending",
          createdAt: new Date(NOW),
          expiresAt: new Date(NOW + 1_000),
        }),
    );
    expect(refusal).toContain("operator_invites_roles_invitable");
  });

  it("keeps an invitation once it exists", async () => {
    const email = "zhanat@bank.example";
    await invite(email);
    const [row] = await database()
      .select()
      .from(operatorInvites)
      .where(eq(operatorInvites.sub, email));
    if (row === undefined) {
      throw new Error("no row");
    }
    // DELETE is swallowed by the rule and the row survives, so the application must not read a
    // successful delete as a deletion.
    await database().delete(operatorInvites).where(eq(operatorInvites.id, row.id));
    const after = await database()
      .select({ id: operatorInvites.id })
      .from(operatorInvites)
      .where(eq(operatorInvites.id, row.id));
    expect(after).toHaveLength(1);

    // Every identifying column raises; the two a claim writes do not.
    for (const [column, value] of [
      ["sub", `other-${email}`],
      ["token_hash", "decode(repeat('aa', 32), 'hex')"],
      ["invited_by", `'${OTHER_ADMIN}'`],
      ["expires_at", "date_trunc('milliseconds', now() + interval '99 days')"],
      ["roles", `'["operator"]'::jsonb`],
    ] as const) {
      const literal = column === "sub" ? `'${value}'` : value;
      const guarded = await rejectionText(async () =>
        database().execute(
          sql.raw(`UPDATE operator_invites SET ${column} = ${literal} WHERE id = '${row.id}'`),
        ),
      );
      expect(guarded, column).toContain("allows a change to state and claimed_at only");
    }
    // The two columns a claim writes are the two the guard does not name.
    await database().execute(
      sql.raw(
        `UPDATE operator_invites SET state = 'claimed', claimed_at = date_trunc('milliseconds', now()) WHERE id = '${row.id}'`,
      ),
    );
    expect(
      await rejectionText(async () => database().execute(sql.raw("TRUNCATE operator_invites"))),
    ).toContain("append-only");
  });

  it("writes nothing for a reviewer pressing the button", async () => {
    const email = "nobody@bank.example";
    expect(
      await createInvite(inviteDeps(), {
        actorSub: REVIEWER,
        actorRoles: ["reviewer"],
        email,
        role: "reviewer",
      }),
    ).toEqual({ ok: false, code: "forbidden" });
    expect(
      await database()
        .select({ id: operatorInvites.id })
        .from(operatorInvites)
        .where(eq(operatorInvites.sub, email)),
    ).toEqual([]);
  });

  it("refuses an admin the register has deactivated, whatever their session says", async () => {
    await database()
      .update(operatorAccounts)
      .set({ active: false })
      .where(eq(operatorAccounts.sub, OTHER_ADMIN));
    try {
      expect(
        await createInvite(inviteDeps(), {
          actorSub: OTHER_ADMIN,
          actorRoles: ["admin"],
          email: "ignored@bank.example",
          role: "reviewer",
        }),
      ).toEqual({ ok: false, code: "forbidden" });
    } finally {
      await database()
        .update(operatorAccounts)
        .set({ active: true })
        .where(eq(operatorAccounts.sub, OTHER_ADMIN));
    }
  });

  it("keeps the chain valid through every invitation and claim this file made", async () => {
    const report = await verifyAuditChain({ db: database() });
    expect(report.valid).toBe(true);
    expect(report.firstBreakAt).toBeUndefined();
    expect(report.head?.sequenceNumber).toBeGreaterThan(1n);
  });
});

/**
 * Withdrawing an invitation and taking a member's access away, on the same register.
 *
 * These two share this file's bootstrap rather than bringing their own: a second throwaway
 * database and a second set of seeded operators would be a hundred lines copied to prove the same
 * migrations run.
 *
 * What only a real database can show here: that the register's UPDATE guards admit exactly the
 * columns these writers touch; that a withdrawn link is refused by the claim path, which is the
 * behaviour the whole feature exists for; that the deactivation and its chain entry are one
 * transaction, with the entry satisfying `audit_events_tool_name_presence` and the chain still
 * verifying; and that a refused precondition leaves both the row and the chain exactly as they
 * were.
 *
 * The rollback when the chain itself refuses the entry is proved in `team-register.test.ts` with a
 * deliberately failing fake: forcing an append to fail against a live register would mean
 * corrupting the chain head. What is proved here is the positive, and that nothing is written when
 * the writer refuses.
 */
describe("withdrawing an invitation and deactivating a member", () => {
  async function chainLength(): Promise<string> {
    const rows = await database()
      .select({ count: sql<string>`count(*)` })
      .from(auditEvents);
    return rows[0]?.count ?? "";
  }

  async function inviteId(email: string): Promise<string> {
    const rows = await database()
      .select({ id: operatorInvites.id })
      .from(operatorInvites)
      .where(and(eq(operatorInvites.sub, email), eq(operatorInvites.state, "pending")))
      .limit(1);
    const id = rows[0]?.id;
    if (id === undefined) {
      throw new Error("no pending invitation");
    }
    return id;
  }

  /**
   * Sorted, not in insertion order: every invitation in this file is minted from the same frozen
   * clock, so two rows for one address share `created_at` to the millisecond and the database owes
   * no order between them.
   */
  async function stateOf(email: string): Promise<readonly string[]> {
    const rows = await database()
      .select({ state: operatorInvites.state })
      .from(operatorInvites)
      .where(eq(operatorInvites.sub, email));
    return rows.map((row) => row.state).sort();
  }

  const revokeDeps = (): Parameters<typeof revokeInvite>[0] => ({ db: database() });

  const deactivateDeps = (now = NOW): Parameters<typeof deactivateMember>[0] => ({
    db: database(),
    clock: () => now,
  });

  it("withdraws a live invitation, frees the address, and adds nothing to the chain", async () => {
    const email = "withdrawn@bank.example";
    await invite(email, "operator");
    const id = await inviteId(email);
    const before = await chainLength();

    expect(await revokeInvite(revokeDeps(), { actorRoles: ["admin"], inviteId: id })).toEqual({
      ok: true,
      sub: email,
    });
    expect(await stateOf(email)).toEqual(["revoked"]);
    // The honest limitation, pinned rather than left in prose: there is no event type for a
    // withdrawal, so the chain holds the invitation and no record of its cancellation.
    expect(await chainLength()).toBe(before);

    // And the address is immediately invitable again: the partial unique index only reserves a
    // `pending` row, which is why withdrawing one is the useful act.
    await expect(
      createInvite(inviteDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        email,
        role: "reviewer",
      }),
    ).resolves.toMatchObject({ ok: true });
    expect(await stateOf(email)).toEqual(["pending", "revoked"]);
  });

  it("refuses the link it withdrew, which is the point of withdrawing it", async () => {
    const email = "cancelled@bank.example";
    const token = await invite(email, "operator");
    const enrolment = enrol(token, email);

    expect(
      await revokeInvite(revokeDeps(), {
        actorRoles: ["admin"],
        inviteId: await inviteId(email),
      }),
    ).toMatchObject({ ok: true });

    // The claim path looks a token up by its hash and only among `pending` rows, so a withdrawn
    // link is as good as one that never existed.
    expect(await readPendingInvite({ db: database(), clock: () => NOW }, token)).toBeUndefined();
    expect(
      await claimInvite(claimDeps(), {
        token,
        password: "this-must-not-land",
        totpCode: totpCodeFor(enrolment.secret, NOW),
        envelope: enrolment.envelope,
      }),
    ).toEqual({ ok: false, code: "invalid_or_expired" });
    const accounts = await database()
      .select({ sub: operatorAccounts.sub })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));
    expect(accounts).toEqual([]);
  });

  it("tells a withdrawn, a used and an unknown invitation apart", async () => {
    const email = "twice@bank.example";
    await invite(email);
    const id = await inviteId(email);
    await revokeInvite(revokeDeps(), { actorRoles: ["admin"], inviteId: id });
    expect(await revokeInvite(revokeDeps(), { actorRoles: ["admin"], inviteId: id })).toEqual({
      ok: false,
      code: "already_revoked",
    });

    // One that somebody used.
    const claimed = "used@bank.example";
    const token = await invite(claimed, "operator");
    const used = await inviteId(claimed);
    const enrolment = enrol(token, claimed);
    await claimInvite(claimDeps(), {
      token,
      password: "chosen-by-the-invitee",
      totpCode: totpCodeFor(enrolment.secret, NOW),
      envelope: enrolment.envelope,
    });
    expect(await revokeInvite(revokeDeps(), { actorRoles: ["admin"], inviteId: used })).toEqual({
      ok: false,
      code: "already_claimed",
    });

    // An id of the right shape that this register does not hold, and one of the wrong shape.
    for (const unknown of ["inv_AAAAAAAAAAAAAAAAAAAAAA", "not-an-id", "", 7, null]) {
      expect(
        await revokeInvite(revokeDeps(), { actorRoles: ["admin"], inviteId: unknown }),
        JSON.stringify(unknown),
      ).toEqual({ ok: false, code: "not_found" });
    }
    // And a role that may not: nothing is read at all.
    expect(await revokeInvite(revokeDeps(), { actorRoles: ["operator"], inviteId: id })).toEqual({
      ok: false,
      code: "forbidden",
    });
  });

  it("deactivates a member and records it in the same chain, in one transaction", async () => {
    const email = "leaver@bank.example";
    const token = await invite(email, "operator");
    const enrolment = enrol(token, email);
    await claimInvite(claimDeps(), {
      token,
      password: "chosen-by-the-invitee",
      totpCode: totpCodeFor(enrolment.secret, NOW),
      envelope: enrolment.envelope,
    });
    const beforeRow = await database()
      .select()
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));

    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        sub: email,
      }),
    ).toEqual({ ok: true, sub: email });

    const afterRow = await database()
      .select()
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, email));
    // `active` and nothing else: the `0006` guard raises on any other column, so this is both the
    // behaviour and the proof that the statement respected it.
    expect(afterRow[0]).toEqual({ ...beforeRow[0], active: false });

    const events = await database()
      .select({
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
        payload: auditEvents.payload,
      })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    const mine = events.filter((event) => JSON.stringify(event.payload).includes(email));
    expect(mine.map((event) => event.eventType)).toEqual([
      "operator_invited",
      "operator_activated",
      "operator_deactivated",
    ]);
    const entry = mine[2];
    expect(entry?.toolName).toBeNull();
    expect(entry?.payload).toMatchObject({
      kind: "operator_deactivated",
      operatorSub: ADMIN,
      subjectSub: email,
      outcome: "success",
    });
    // `operator_deactivated` carries no roles, and the schema refuses one.
    expect(Object.keys(entry?.payload as Record<string, unknown>).sort()).toEqual([
      "kind",
      "operatorSub",
      "outcome",
      "recordedAt",
      "requestId",
      "subjectSub",
      "timestamp",
    ]);

    // One chain for the admin's invitation, the invitee's activation and this, in the order they
    // happened, and the real verifier recomputes every hash in it.
    await expect(verifyAuditChain({ db: database(), timeoutMs: 30_000 })).resolves.toMatchObject({
      valid: true,
    });

    // And a second press changes nothing.
    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        sub: email,
      }),
    ).toEqual({ ok: false, code: "already_inactive" });
  });

  it("refuses the actor's own account, and leaves the row and the chain alone", async () => {
    const before = await chainLength();
    for (const sub of [ADMIN, ADMIN.toUpperCase()]) {
      expect(
        await deactivateMember(deactivateDeps(), {
          actorSub: ADMIN,
          actorRoles: ["admin"],
          sub,
        }),
        sub,
      ).toEqual({ ok: false, code: "self" });
    }
    const rows = await database()
      .select({ active: operatorAccounts.active })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, ADMIN));
    expect(rows[0]?.active).toBe(true);
    expect(await chainLength()).toBe(before);
  });

  it("refuses an account it does not hold, and a caller the register does not trust", async () => {
    const before = await chainLength();
    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        sub: "nobody@bank.example",
      }),
    ).toEqual({ ok: false, code: "not_found" });
    // An actor the register knows as a reviewer, whatever a session might say.
    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: REVIEWER,
        actorRoles: ["admin"],
        sub: OTHER_ADMIN,
      }),
    ).toEqual({ ok: false, code: "forbidden" });
    expect(await chainLength()).toBe(before);
  });

  it("deactivates an admin while another remains, and the lone admin cannot be reached", async () => {
    // `last_admin` is unreachable through this path, and the test says which refusal arrives
    // instead rather than pretending the other one does: the actor is an active admin and is not
    // the target, so an admin always remains.
    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        sub: OTHER_ADMIN,
      }),
    ).toEqual({ ok: true, sub: OTHER_ADMIN });

    const admins = await database()
      .select({ sub: operatorAccounts.sub })
      .from(operatorAccounts)
      .where(
        and(
          eq(operatorAccounts.active, true),
          sql`${operatorAccounts.roles} @> '["admin"]'::jsonb`,
        ),
      );
    expect(admins.map((row) => row.sub)).toEqual([ADMIN]);
    // The only admin left, targeting themselves: `self`, not `last_admin`.
    expect(
      await deactivateMember(deactivateDeps(), {
        actorSub: ADMIN,
        actorRoles: ["admin"],
        sub: ADMIN,
      }),
    ).toEqual({ ok: false, code: "self" });
  });

  it("reads the account half of the chain, newest first, and only those four kinds", async () => {
    const rows = await database()
      .select({
        sequenceNumber: auditEvents.sequenceNumber,
        eventType: auditEvents.eventType,
        recordedAt: auditEvents.recordedAt,
        payload: auditEvents.payload,
      })
      .from(auditEvents)
      .where(inArray(auditEvents.eventType, ACCOUNT_EVENT_KINDS))
      .orderBy(desc(auditEvents.sequenceNumber))
      .limit(25);
    expect(rows.length).toBeGreaterThan(2);

    const read = accountActivity(rows, 25);
    // Every row this screen reads is one of the four, and every one of them projected.
    expect(read.unreadable).toBe(0);
    expect(read.events).toHaveLength(rows.length);
    expect(new Set(read.events.map((event) => event.kind)).size).toBeGreaterThan(1);
    // Newest first, and each entry names a person on both sides.
    const numbers = read.events.map((event) => event.sequenceNumber);
    expect([...numbers].sort((left, right) => right - left)).toEqual(numbers);
    for (const event of read.events) {
      expect(event.subject).toContain("@");
      expect(event.actor).toContain("@");
    }
  });
});
