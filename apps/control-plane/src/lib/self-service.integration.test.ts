import { existsSync } from "node:fs";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

import { createDatabase, operatorAccounts, readDatabaseEnv, type Database } from "@mcpshield/db";
import { generateTotpSecret, hashPassword } from "@mcpshield/identity";
import { eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { findOperatorAccount } from "./operator-accounts";
import { createOperatorAuth } from "./operator-auth";
import { decidePassword, decideTotp } from "./operator-login";
import { GOOGLE_PASSWORD_MARKER, provisionSelfServiceAccount } from "./self-service";
import { sqlStateOf } from "./sql-errors";

/**
 * Hosted mode against a real register, on a throwaway database migrated with the real migrations.
 * Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 *
 * What only a real register can prove: that a seeded operator's row survives every self-service
 * attempt on its address byte for byte, that the CHECKs of `0006` refuse every inconsistent row,
 * and that the UPDATE guard refuses a change to anything but `active` and `roles` — including the
 * two columns that did not exist when the guard of `0003` was written.
 *
 * `roles` is the one column the allowance has gained since: migration `0009` let it through so
 * that the console could grant and revoke `admin` at all, and four eyes on that change moved to
 * `role_change_proposals_four_eyes` plus the one writer. This file holds the rest of the list.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const PASSWORD = "correct horse battery staple";
const OPERATOR_SUB = "officer@bank.example";
const NEWCOMER_SUB = "newcomer@demo.example";
const VISITOR_SUB = "visitor@demo.example";
const CHEAP = { cost: 1024, blockSize: 8, parallelization: 1 } as const;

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

let database: { readonly url: string; readonly name: string } | undefined;
let db: Database | undefined;
let close: (() => Promise<void>) | undefined;
let auth: Extract<ReturnType<typeof createOperatorAuth>, { ok: true }> | undefined;
let operatorHash = "";
let operatorSeed: Uint8Array = new Uint8Array();

function register(): Database {
  if (db === undefined) {
    throw new Error("register not open");
  }
  return db;
}

function contour(): NonNullable<typeof auth> {
  if (auth === undefined) {
    throw new Error("contour not built");
  }
  return auth;
}

/** The SQLSTATE a statement fails with, or `undefined` when it succeeds. */
async function stateOf(statement: ReturnType<typeof sql>): Promise<string | undefined> {
  try {
    await register().execute(statement);
    return undefined;
  } catch (error) {
    return sqlStateOf(error);
  }
}

/** Every column of a row, as a plain record, for a before/after comparison. */
async function rowOf(sub: string): Promise<Record<string, unknown> | undefined> {
  const rows = await register()
    .select()
    .from(operatorAccounts)
    .where(eq(operatorAccounts.sub, sub));
  const row = rows[0];
  if (row === undefined) {
    return undefined;
  }
  return {
    ...row,
    totpSecret: row.totpSecret === null ? null : Buffer.from(row.totpSecret).toString("hex"),
  };
}

beforeAll(async () => {
  const name = `cp_self_service_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  database = { url: url.toString(), name };

  const handle = createDatabase(database.url);
  db = handle.db;
  close = handle.close;
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });

  const built = createOperatorAuth({
    MCPSHIELD_OPERATOR_SESSION_KEY: generateKeyPairSync("ed25519")
      .privateKey.export({ type: "pkcs8", format: "pem" })
      .toString(),
    MCPSHIELD_OPERATOR_AUDIENCE: "evorra-control-plane",
    MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "evorra-control-plane",
    MCPSHIELD_OPERATOR_TOTP_KEY: randomBytes(32).toString("hex"),
  });
  if (!built.ok) {
    throw new Error(built.code);
  }
  auth = built;

  const hashed = hashPassword(PASSWORD, CHEAP);
  if (!hashed.ok) {
    throw new Error(hashed.code);
  }
  operatorHash = hashed.encoded;
  const wrapped = built.secrets.wrap(generateTotpSecret(), OPERATOR_SUB);
  if (!wrapped.ok) {
    throw new Error(wrapped.code);
  }
  operatorSeed = wrapped.wrapped;
  // As the seed script and an invite insert it: no provider, no mfa_required. The defaults of
  // migration 0006 have to make this a password operator with a mandatory second factor.
  await handle.db.insert(operatorAccounts).values({
    sub: OPERATOR_SUB,
    email: OPERATOR_SUB,
    passwordHash: operatorHash,
    totpSecret: operatorSeed,
    roles: ["operator"],
    active: true,
  });
}, 120_000);

afterAll(async () => {
  await close?.();
  if (database !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
  }
}, 60_000);

describe("a seeded operator after migration 0006", () => {
  it("is a password account with a mandatory second factor by default", async () => {
    const account = await findOperatorAccount(register(), OPERATOR_SUB);
    expect(account?.provider).toBe("password");
    expect(account?.mfaRequired).toBe(true);
    expect(account?.totpSecret).not.toBeNull();
    expect(await decidePassword(register(), OPERATOR_SUB, PASSWORD)).toEqual({
      accepted: true,
      roles: ["operator"],
      mfaRequired: true,
    });
  });
});

describe("email sign-up", () => {
  it("creates a reviewer that signs in with a password alone and has no second step", async () => {
    const hashed = hashPassword("a long enough password", CHEAP);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    expect(
      await provisionSelfServiceAccount(register(), {
        provider: "password",
        sub: NEWCOMER_SUB,
        passwordHash: hashed.encoded,
      }),
    ).toEqual({ ok: true, roles: ["reviewer"], created: true });

    const account = await findOperatorAccount(register(), NEWCOMER_SUB);
    expect(account).toMatchObject({
      provider: "password",
      mfaRequired: false,
      totpSecret: null,
      roles: ["reviewer"],
      active: true,
    });
    expect(await decidePassword(register(), NEWCOMER_SUB, "a long enough password")).toEqual({
      accepted: true,
      roles: ["reviewer"],
      mfaRequired: false,
    });
    expect(await decidePassword(register(), NEWCOMER_SUB, "wrong password here")).toEqual({
      accepted: false,
    });
    // There is no code to pass: a pending token for this account would be refused at the second step.
    expect(await decideTotp(register(), contour(), NEWCOMER_SUB, "123456", Date.now())).toEqual({
      accepted: false,
    });
  });

  it("refuses an address the register already holds, whoever holds it", async () => {
    const hashed = hashPassword("another long password", CHEAP);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    for (const sub of [OPERATOR_SUB, NEWCOMER_SUB]) {
      expect(
        await provisionSelfServiceAccount(register(), {
          provider: "password",
          sub,
          passwordHash: hashed.encoded,
        }),
        sub,
      ).toEqual({ ok: false, code: "refused" });
    }
  });
});

describe("Google sign-in", () => {
  it("creates a reviewer once and reads it back after", async () => {
    expect(
      await provisionSelfServiceAccount(register(), { provider: "google", sub: VISITOR_SUB }),
    ).toEqual({
      ok: true,
      roles: ["reviewer"],
      created: true,
    });
    expect(
      await provisionSelfServiceAccount(register(), { provider: "google", sub: VISITOR_SUB }),
    ).toEqual({
      ok: true,
      roles: ["reviewer"],
      created: false,
    });
    const account = await findOperatorAccount(register(), VISITOR_SUB);
    expect(account).toMatchObject({
      provider: "google",
      passwordHash: GOOGLE_PASSWORD_MARKER,
      mfaRequired: false,
      totpSecret: null,
      roles: ["reviewer"],
    });
    // The marker is not a password: the password path refuses this row like any wrong password.
    expect(await decidePassword(register(), VISITOR_SUB, GOOGLE_PASSWORD_MARKER)).toEqual({
      accepted: false,
    });
  });

  it("is refused for an operator's address, and the operator's row does not change", async () => {
    const before = await rowOf(OPERATOR_SUB);
    expect(before).toBeDefined();

    expect(
      await provisionSelfServiceAccount(register(), { provider: "google", sub: OPERATOR_SUB }),
    ).toEqual({
      ok: false,
      code: "refused",
    });
    const hashed = hashPassword("yet another long password", CHEAP);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    expect(
      await provisionSelfServiceAccount(register(), {
        provider: "password",
        sub: OPERATOR_SUB,
        passwordHash: hashed.encoded,
      }),
    ).toEqual({ ok: false, code: "refused" });

    expect(await rowOf(OPERATOR_SUB)).toEqual(before);
    // And the operator still has to present a code.
    expect(await decidePassword(register(), OPERATOR_SUB, PASSWORD)).toEqual({
      accepted: true,
      roles: ["operator"],
      mfaRequired: true,
    });
  });

  it("is refused for an email account's address: a password row keeps its own path", async () => {
    const before = await rowOf(NEWCOMER_SUB);
    expect(
      await provisionSelfServiceAccount(register(), { provider: "google", sub: NEWCOMER_SUB }),
    ).toEqual({
      ok: false,
      code: "refused",
    });
    expect(await rowOf(NEWCOMER_SUB)).toEqual(before);
  });

  it("is bounded by the allowlist for a new address and not for an existing one", async () => {
    expect(
      await provisionSelfServiceAccount(
        register(),
        { provider: "google", sub: "outsider@elsewhere.example" },
        ["demo.example"],
      ),
    ).toEqual({ ok: false, code: "refused" });
    expect(await findOperatorAccount(register(), "outsider@elsewhere.example")).toBeUndefined();
    expect(
      (
        await provisionSelfServiceAccount(register(), { provider: "google", sub: VISITOR_SUB }, [
          "bank.example",
        ])
      ).ok,
    ).toBe(true);
  });
});

describe("the CHECKs of migration 0006", () => {
  it("refuse every row whose provider, hash and second factor disagree", async () => {
    const cases: readonly [string, ReturnType<typeof sql>][] = [
      [
        "google with a scrypt record",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c1@demo.example', 'c1@demo.example', ${operatorHash}, null, 'google', false, '["reviewer"]'::jsonb, true)`,
      ],
      [
        "password with the google marker",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c2@demo.example', 'c2@demo.example', ${GOOGLE_PASSWORD_MARKER}, null, 'password', false, '["reviewer"]'::jsonb, true)`,
      ],
      [
        "an unknown provider",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c3@demo.example', 'c3@demo.example', ${operatorHash}, null, 'github', false, '["reviewer"]'::jsonb, true)`,
      ],
      [
        "mfa required without a seed",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c4@demo.example', 'c4@demo.example', ${operatorHash}, null, 'password', true, '["reviewer"]'::jsonb, true)`,
      ],
      [
        "a seed without mfa required",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c5@demo.example', 'c5@demo.example', ${operatorHash}, ${Buffer.from(operatorSeed)}, 'password', false, '["reviewer"]'::jsonb, true)`,
      ],
      [
        "a seed too short to be a wrapped one",
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('c6@demo.example', 'c6@demo.example', ${operatorHash}, ${Buffer.alloc(10)}, 'password', true, '["reviewer"]'::jsonb, true)`,
      ],
    ];
    for (const [label, statement] of cases) {
      expect(await stateOf(statement), label).toBe("23514");
    }
    const count = await register()
      .select({ count: sql<number>`count(*)::int` })
      .from(operatorAccounts)
      .where(sql`${operatorAccounts.sub} like 'c%@demo.example'`);
    expect(count[0]?.count).toBe(0);
  });

  it("admit the two consistent self-service shapes and the operator shape", async () => {
    expect(
      await stateOf(
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('ok1@demo.example', 'ok1@demo.example', ${GOOGLE_PASSWORD_MARKER}, null, 'google', false, '["reviewer"]'::jsonb, true)`,
      ),
    ).toBeUndefined();
    expect(
      await stateOf(
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('ok2@demo.example', 'ok2@demo.example', ${operatorHash}, null, 'password', false, '["reviewer"]'::jsonb, true)`,
      ),
    ).toBeUndefined();
    // A Google row holding a seed is consistent for the schema (the factor matches the seed, the
    // hash matches the provider). Nothing creates one, and it is inert if someone does: the
    // password path never accepts the marker, so the pending token that reaches the second step
    // is never minted for it. Recorded here so the schema's shape is stated, not assumed.
    expect(
      await stateOf(
        sql`insert into operator_accounts (sub, email, password_hash, totp_secret, provider, mfa_required, roles, active)
            values ('ok3@demo.example', 'ok3@demo.example', ${GOOGLE_PASSWORD_MARKER}, ${Buffer.from(operatorSeed)}, 'google', true, '["reviewer"]'::jsonb, true)`,
      ),
    ).toBeUndefined();
    expect(await decidePassword(register(), "ok3@demo.example", GOOGLE_PASSWORD_MARKER)).toEqual({
      accepted: false,
    });
  });
});

describe("the rewritten UPDATE guard", () => {
  it("refuses a change to the second factor, the provider, the credential and the identity", async () => {
    const before = await rowOf(OPERATOR_SUB);
    for (const [label, statement] of [
      [
        "mfa_required off",
        sql`update operator_accounts set mfa_required = false where sub = ${OPERATOR_SUB}`,
      ],
      [
        "provider to google",
        sql`update operator_accounts set provider = 'google' where sub = ${OPERATOR_SUB}`,
      ],
      [
        "seed to null",
        sql`update operator_accounts set totp_secret = null where sub = ${OPERATOR_SUB}`,
      ],
      [
        "seed to another",
        sql`update operator_accounts set totp_secret = ${Buffer.alloc(60, 7)} where sub = ${OPERATOR_SUB}`,
      ],
      [
        "hash",
        sql`update operator_accounts set password_hash = ${GOOGLE_PASSWORD_MARKER} where sub = ${OPERATOR_SUB}`,
      ],
      [
        "email",
        sql`update operator_accounts set email = 'other@bank.example' where sub = ${OPERATOR_SUB}`,
      ],
      // Both the factor and the seed at once, so the CHECK would hold: the guard still refuses it.
      [
        "factor and seed together",
        sql`update operator_accounts set mfa_required = false, totp_secret = null where sub = ${OPERATOR_SUB}`,
      ],
      // The hole the old `<>` guard had: NULL on one side made the comparison NULL, and the guard
      // passed. A self-service row gaining a seed must be refused the same way.
      [
        "seed from null to a value",
        sql`update operator_accounts set totp_secret = ${Buffer.from(operatorSeed)}, mfa_required = true where sub = ${NEWCOMER_SUB}`,
      ],
    ] as const) {
      const state = await stateOf(statement);
      // P0001 is the guard's RAISE; 23514 would be the CHECK. Either way the row is refused, and
      // the assertion below is the one that matters: nothing changed.
      expect(state, label).toBeDefined();
      expect(["P0001", "23514"], label).toContain(state);
    }
    expect(await rowOf(OPERATOR_SUB)).toEqual(before);
    expect((await rowOf(NEWCOMER_SUB))?.["totpSecret"]).toBeNull();
  });

  it("allows a change to roles since 0009, and nothing joined it", async () => {
    // The column that left the forbidden list, and the reason the list is still worth a test: an
    // approval has to be able to write this and nothing else, and the guard is what makes the
    // one-column statement in `./role-change-register` a statement about one column.
    const before = await rowOf(OPERATOR_SUB);
    expect(
      await stateOf(
        sql`update operator_accounts set roles = '["admin","operator"]'::jsonb where sub = ${OPERATOR_SUB}`,
      ),
    ).toBeUndefined();
    expect((await rowOf(OPERATOR_SUB))?.["roles"]).toEqual(["admin", "operator"]);
    // Both allowed columns in one statement, and then back: nothing else about the row moved.
    expect(
      await stateOf(
        sql`update operator_accounts set roles = ${JSON.stringify(before?.["roles"])}::jsonb, active = true where sub = ${OPERATOR_SUB}`,
      ),
    ).toBeUndefined();
    expect(await rowOf(OPERATOR_SUB)).toEqual(before);
    // A role set the account CHECK refuses is still refused, so the wider allowance is not a way
    // to write a role this deployment does not know.
    expect(
      await stateOf(
        sql`update operator_accounts set roles = '["wizard"]'::jsonb where sub = ${OPERATOR_SUB}`,
      ),
    ).toBe("23514");
    expect(await rowOf(OPERATOR_SUB)).toEqual(before);
  });

  it("allows a change to active, both ways", async () => {
    expect(
      await stateOf(sql`update operator_accounts set active = false where sub = ${VISITOR_SUB}`),
    ).toBeUndefined();
    expect((await findOperatorAccount(register(), VISITOR_SUB))?.active).toBe(false);
    // A deactivated Google account is refused by Google too.
    expect(
      await provisionSelfServiceAccount(register(), { provider: "google", sub: VISITOR_SUB }),
    ).toEqual({
      ok: false,
      code: "refused",
    });
    expect(
      await stateOf(sql`update operator_accounts set active = true where sub = ${VISITOR_SUB}`),
    ).toBeUndefined();
    expect((await findOperatorAccount(register(), VISITOR_SUB))?.active).toBe(true);
  });
});
