import { createDatabase, operatorAccounts } from "@mcpshield/db";
import { hashPassword, wrapTotpSecret } from "@mcpshield/identity";
import { z } from "zod";

/**
 * Seed the first admin operator so a fresh deployment can sign in.
 *
 *   node --experimental-strip-types apps/control-plane/scripts/seed-admin.ts <email> <password> <base32-totp-seed>
 *
 * Reads DATABASE_URL and MCPSHIELD_OPERATOR_TOTP_KEY (hex) from the environment. Fail-fast and
 * fail-closed; never prints a stack, the connection string or any key material.
 */

const argsSchema = z.object({
  email: z.string().min(1).max(320),
  password: z.string().min(12).max(128),
  totp: z
    .string()
    .regex(/^[A-Z2-7]+$/)
    .min(32),
});

function fail(code: string, exitCode: number): never {
  process.stderr.write(`${code}\n`);
  process.exit(exitCode);
}

/** The SQLSTATE of a driver error, if any; nothing else is read off it. */
function sqlState(error: unknown): string | undefined {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const code: unknown = Object.getOwnPropertyDescriptor(current, "code")?.value;
    if (typeof code === "string") {
      return code;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}

void (async () => {
  const parsed = argsSchema.safeParse({
    email: process.argv[2],
    password: process.argv[3],
    totp: process.argv[4],
  });
  if (!parsed.success) {
    process.stderr.write("usage: seed:admin <email> <password> <base32-totp-seed>\n");
    process.exit(2);
  }
  const { email, password, totp } = parsed.data;

  // One identity, one spelling: the register's CHECK enforces lower-case NFC and sub = email.
  if (email !== email.toLowerCase().normalize("NFC")) {
    fail("email_not_canonical", 1);
  }

  const databaseUrl = process.env["DATABASE_URL"];
  if (databaseUrl === undefined || databaseUrl === "") {
    fail("missing_database_url", 1);
  }
  const totpKeyHex = process.env["MCPSHIELD_OPERATOR_TOTP_KEY"];
  if (
    totpKeyHex === undefined ||
    totpKeyHex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(totpKeyHex)
  ) {
    fail("missing_totp_key", 1);
  }

  const hashed = hashPassword(password);
  if (!hashed.ok) {
    fail(hashed.code, 1);
  }

  // The base32 string is wrapped as-is: login unwraps it and feeds it straight to verifyTotp.
  const wrapped = wrapTotpSecret(totp, Buffer.from(totpKeyHex, "hex"), email);
  if (!wrapped.ok) {
    fail(wrapped.code, 1);
  }

  const handle = createDatabase(databaseUrl);
  try {
    // No ON CONFLICT: the first seed succeeds, a second hits the unique email and is told so.
    await handle.db.insert(operatorAccounts).values({
      sub: email,
      email,
      passwordHash: hashed.encoded,
      totpSecret: wrapped.wrapped,
      roles: ["admin"],
      active: true,
    });
  } catch (error) {
    const state = sqlState(error);
    await handle.close();
    if (state === "23505") {
      fail("already_seeded", 2);
    }
    fail(state ?? "unexpected_error", 1);
  }
  await handle.close();
  process.stdout.write(`${email}\n`);
  process.exit(0);
})();
