import { existsSync } from "node:fs";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

import { createDatabase, operatorAccounts, readDatabaseEnv, type Database } from "@mcpshield/db";
import { generateTotpSecret, hashPassword } from "@mcpshield/identity";
import { sql } from "drizzle-orm";
import { createHmac } from "node:crypto";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createOperatorAuth } from "./operator-auth";
import { decidePassword, decideTotp } from "./operator-login";

/**
 * The two login decisions against a real register, on a throwaway database migrated with the
 * real migrations. Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const PASSWORD = "correct horse battery staple";
const SUB = "aigerim@bank.example";
const OTHER_SUB = "dana@bank.example";
/** Active, and holding a seed that was wrapped for someone else. */
const BORROWED_SUB = "ruslan@bank.example";
/** Cheap on purpose: the production cost is covered by the identity package's own tests. */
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

/** RFC 6238 over the seed, so the expected code comes from the definition, not from the code under test. */
function codeFor(secretBase32: string, now: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secretBase32.replace(/=+$/, "")) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  }
  const bytes = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const mac = createHmac("sha1", bytes).update(counter).digest();
  const offset = (mac.readUInt8(mac.length - 1) & 0x0f) >>> 0;
  const value = mac.readUInt32BE(offset) & 0x7f_ff_ff_ff;
  return (value % 1_000_000).toString().padStart(6, "0");
}

let database: { readonly url: string; readonly name: string } | undefined;
let db: Database | undefined;
let close: (() => Promise<void>) | undefined;
let auth: Extract<ReturnType<typeof createOperatorAuth>, { ok: true }> | undefined;
let seed = "";

beforeAll(async () => {
  const name = `cp_login_${String(process.pid)}`;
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

  seed = generateTotpSecret();
  const hashed = hashPassword(PASSWORD, CHEAP);
  if (!hashed.ok) {
    throw new Error(hashed.code);
  }
  const wrapped = built.secrets.wrap(seed, SUB);
  if (!wrapped.ok) {
    throw new Error(wrapped.code);
  }
  await handle.db.insert(operatorAccounts).values([
    {
      sub: SUB,
      email: SUB,
      passwordHash: hashed.encoded,
      totpSecret: wrapped.wrapped,
      roles: ["operator"],
      active: true,
    },
    {
      sub: OTHER_SUB,
      email: OTHER_SUB,
      passwordHash: hashed.encoded,
      totpSecret: wrapped.wrapped,
      roles: ["admin"],
      active: false,
    },
    {
      sub: BORROWED_SUB,
      email: BORROWED_SUB,
      passwordHash: hashed.encoded,
      // Copied from the first row, as whoever can insert a row would copy it.
      totpSecret: wrapped.wrapped,
      roles: ["admin"],
      active: true,
    },
  ]);
}, 120_000);

afterAll(async () => {
  await close?.();
  if (database !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
  }
}, 60_000);

describe("the password decision", () => {
  it("accepts the right password and reports the account's roles", async () => {
    const decision = await decidePassword(db as Database, SUB, PASSWORD);
    expect(decision.accepted).toBe(true);
    expect(decision.accepted ? decision.roles : []).toEqual(["operator"]);
  });

  it("refuses a wrong password, an unknown address and a deactivated account alike", async () => {
    for (const [sub, password] of [
      [SUB, "wrong"],
      [SUB, `${PASSWORD} `],
      ["nobody@bank.example", PASSWORD],
      // The row exists and the password matches; the account is switched off.
      [OTHER_SUB, PASSWORD],
    ] as const) {
      const decision = await decidePassword(db as Database, sub, password);
      expect(decision.accepted, `${sub} / ${password}`).toBe(false);
    }
  });
});

describe("the second factor", () => {
  it("accepts the current code", async () => {
    const now = Date.now();
    const decision = await decideTotp(
      db as Database,
      auth as NonNullable<typeof auth>,
      SUB,
      codeFor(seed, now),
      now,
    );
    expect(decision.accepted).toBe(true);
  });

  it("accepts one step of drift either way and nothing beyond it", async () => {
    const now = Date.now();
    for (const shift of [-30_000, 30_000]) {
      const decision = await decideTotp(
        db as Database,
        auth as NonNullable<typeof auth>,
        SUB,
        codeFor(seed, now + shift),
        now,
      );
      expect(decision.accepted, String(shift)).toBe(true);
    }
    for (const shift of [-90_000, 90_000]) {
      const decision = await decideTotp(
        db as Database,
        auth as NonNullable<typeof auth>,
        SUB,
        codeFor(seed, now + shift),
        now,
      );
      expect(decision.accepted, String(shift)).toBe(false);
    }
  });

  it("refuses a malformed code without reaching the seed", async () => {
    const now = Date.now();
    for (const code of ["", "12345", "1234567", "abcdef", "12 345"]) {
      const decision = await decideTotp(
        db as Database,
        auth as NonNullable<typeof auth>,
        SUB,
        code,
        now,
      );
      expect(decision.accepted, code).toBe(false);
    }
  });

  it("refuses a seed wrapped for another account, even with the right code", async () => {
    // This account is active and its password matches, so nothing else refuses it first. Its
    // row holds a seed wrapped for another address, as whoever can insert a row would copy it.
    // The address is additional data, so the copy does not decrypt here and the attacker cannot
    // bring their own authenticator to an account they created.
    expect((await decidePassword(db as Database, BORROWED_SUB, PASSWORD)).accepted).toBe(true);
    const now = Date.now();
    const decision = await decideTotp(
      db as Database,
      auth as NonNullable<typeof auth>,
      BORROWED_SUB,
      codeFor(seed, now),
      now,
    );
    expect(decision.accepted).toBe(false);
  });

  it("refuses a deployment with another wrapping key", async () => {
    const other = createOperatorAuth({
      MCPSHIELD_OPERATOR_SESSION_KEY: generateKeyPairSync("ed25519")
        .privateKey.export({ type: "pkcs8", format: "pem" })
        .toString(),
      MCPSHIELD_OPERATOR_AUDIENCE: "evorra-control-plane",
      MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "evorra-control-plane",
      MCPSHIELD_OPERATOR_TOTP_KEY: randomBytes(32).toString("hex"),
    });
    if (!other.ok) {
      throw new Error(other.code);
    }
    const now = Date.now();
    const decision = await decideTotp(db as Database, other, SUB, codeFor(seed, now), now);
    expect(decision.accepted).toBe(false);
  });
});
