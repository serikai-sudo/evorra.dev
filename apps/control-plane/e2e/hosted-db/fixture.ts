import { createDatabase, operatorAccounts, type Database } from "@mcpshield/db";
import { hashPassword, wrapTotpSecret } from "@mcpshield/identity";
import { eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { createHmac } from "node:crypto";
import { fileURLToPath } from "node:url";

/**
 * The register the hosted-db journey runs against: a throwaway database named by the config,
 * migrated with the real migrations, holding one operator with a password and a TOTP seed. The
 * values are test values and nothing more; the seed is the RFC 6238 test secret.
 */

export const OPERATOR_SUB = "e2e.officer@bank.example";
export const OPERATOR_PASSWORD = "operator passphrase for e2e";
/** `12345678901234567890` in base32: the secret of the RFC 6238 test vectors. */
export const OPERATOR_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

export const NEWCOMER_SUB = "newcomer@demo.example";
export const NEWCOMER_PASSWORD = "twelve characters at least";
/** Mixed case on purpose: the register must hold it lower cased. */
export const VISITOR_EMAIL = "Visitor@Demo.Example";
export const VISITOR_SUB = "visitor@demo.example";

export const GOOGLE_FAILED =
  "Sign in with Google did not complete. Try again, or use your password.";
export const CREATE_FAILED = "Could not create an account with those details.";

const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));
/** Cheap on purpose; the record is self-describing, so the server verifies it as it is. */
const CHEAP = { cost: 1024, blockSize: 8, parallelization: 1 } as const;

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is set by playwright.hosted-db.config.ts`);
  }
  return value;
}

export function fakeGoogle(): string {
  return required("E2E_FAKE_GOOGLE");
}

/** RFC 6238 over the seed, from the definition rather than from the code under test. */
export function totpCodeFor(secretBase32: string, nowMs: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secretBase32.replace(/=+$/u, "")) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  }
  const bytes = Buffer.from((bits.match(/.{8}/gu) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1000 / 30)));
  const mac = createHmac("sha1", bytes).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 0x0f;
  const value = mac.readUInt32BE(offset) & 0x7f_ff_ff_ff;
  return (value % 1_000_000).toString().padStart(6, "0");
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(required("E2E_SERVER_DATABASE_URL"));
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

async function withRegister<T>(run: (db: Database) => Promise<T>): Promise<T> {
  const handle = createDatabase(required("E2E_DATABASE_URL"));
  try {
    return await run(handle.db);
  } finally {
    await handle.close();
  }
}

/** Creates the database the server was pointed at, migrates it and seeds the operator. */
export async function createRegister(): Promise<void> {
  const name = required("E2E_DATABASE_NAME");
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  await withRegister(async (db) => {
    await migrate(db, {
      migrationsFolder: MIGRATIONS,
      migrationsSchema: "drizzle",
      migrationsTable: "__drizzle_migrations",
    });
    const hashed = hashPassword(OPERATOR_PASSWORD, CHEAP);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    const wrapped = wrapTotpSecret(
      OPERATOR_SEED,
      Buffer.from(required("MCPSHIELD_OPERATOR_TOTP_KEY"), "hex"),
      OPERATOR_SUB,
    );
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    // As the seed script inserts it: provider and mfa_required come from the defaults of 0006.
    await db.insert(operatorAccounts).values({
      sub: OPERATOR_SUB,
      email: OPERATOR_SUB,
      passwordHash: hashed.encoded,
      totpSecret: wrapped.wrapped,
      roles: ["operator"],
      active: true,
    });
  });
}

export async function dropRegister(): Promise<void> {
  await asAdmin(`DROP DATABASE IF EXISTS "${required("E2E_DATABASE_NAME")}" WITH (FORCE)`);
}

export type RegisterRow = {
  readonly provider: string;
  readonly mfaRequired: boolean;
  readonly hasSeed: boolean;
  readonly passwordHash: string;
  readonly roles: unknown;
  readonly active: boolean;
};

/** One row as the register holds it, with the seed reduced to its presence. */
export async function registerRow(sub: string): Promise<RegisterRow | undefined> {
  return withRegister(async (db) => {
    const rows = await db
      .select({
        provider: operatorAccounts.provider,
        mfaRequired: operatorAccounts.mfaRequired,
        totpSecret: operatorAccounts.totpSecret,
        passwordHash: operatorAccounts.passwordHash,
        roles: operatorAccounts.roles,
        active: operatorAccounts.active,
      })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, sub));
    const row = rows[0];
    if (row === undefined) {
      return undefined;
    }
    return {
      provider: row.provider,
      mfaRequired: row.mfaRequired,
      hasSeed: row.totpSecret !== null,
      passwordHash: row.passwordHash,
      roles: row.roles,
      active: row.active,
    };
  });
}
