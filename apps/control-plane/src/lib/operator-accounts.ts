import { operatorAccounts, type Database } from "@mcpshield/db";
import { eq } from "drizzle-orm";

/**
 * Reads of `operator_accounts`. The password hash and the wrapped TOTP seed leave this module
 * only towards the two functions in `@mcpshield/identity` that consume them, and never towards a
 * page, a log or a response body.
 */

/** How a row authenticates; the register's CHECK admits exactly these two values. */
export type AccountProvider = "password" | "google";

export type OperatorAccount = {
  readonly sub: string;
  readonly email: string;
  readonly passwordHash: string;
  /** NULL for an account that holds no second factor (hosted demo accounts, migration 0006). */
  readonly totpSecret: Uint8Array | null;
  readonly provider: AccountProvider;
  /** Whether a correct password must be followed by a code; tied to `totpSecret` by CHECK. */
  readonly mfaRequired: boolean;
  readonly roles: readonly string[];
  readonly active: boolean;
};

/**
 * One identity, one spelling. The register stores the address lower case and NFC composed, and
 * the token schema refuses any other form, because four eyes is decided by comparing two of these
 * strings: `a@bank.example` and `A@bank.example` would be two accounts for one person, and that
 * person could approve their own change while the record claimed there were two.
 *
 * Normalising the submitted address rather than rejecting it is right here: a person typing their
 * own address in a form is not an attack, and the value is only ever used to look a row up or to
 * create a row that the register will check again anyway.
 *
 * One predicate for the shape, matching `operator_accounts_email_shape` in migration 0003 and
 * `isCanonicalSubject` in `@mcpshield/identity`. Having three slightly different ideas of what an
 * address is would mean an address this accepted could still be refused further down for a reason
 * that has nothing to do with what the caller was doing: an invite with two `@` used to come back
 * saying a secret could not be sealed.
 */
const SHAPE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/u;

export function canonicalSubject(raw: unknown): string | undefined {
  if (typeof raw !== "string") {
    return undefined;
  }
  const canonical = raw.trim().toLowerCase().normalize("NFC");
  if (canonical.length === 0 || canonical.length > 256) {
    return undefined;
  }
  // No control characters, no bidi marks: this string reaches the audit trail an operator reads.
  if (/[\p{Cc}\p{Cf}]/u.test(canonical)) {
    return undefined;
  }
  return SHAPE.test(canonical) ? canonical : undefined;
}

export async function findOperatorAccount(
  db: Database,
  sub: string,
): Promise<OperatorAccount | undefined> {
  const rows = await db
    .select({
      sub: operatorAccounts.sub,
      email: operatorAccounts.email,
      passwordHash: operatorAccounts.passwordHash,
      totpSecret: operatorAccounts.totpSecret,
      provider: operatorAccounts.provider,
      mfaRequired: operatorAccounts.mfaRequired,
      roles: operatorAccounts.roles,
      active: operatorAccounts.active,
    })
    .from(operatorAccounts)
    .where(eq(operatorAccounts.sub, sub))
    .limit(1);
  const row = rows[0];
  if (row === undefined) {
    return undefined;
  }
  return {
    sub: row.sub,
    email: row.email,
    passwordHash: row.passwordHash,
    totpSecret: row.totpSecret,
    // Anything but the Google marker is read as a password row: that is the stricter reading,
    // because a password row has to present a scrypt record, which such a row cannot.
    provider: row.provider === "google" ? "google" : "password",
    mfaRequired: row.mfaRequired,
    roles: Array.isArray(row.roles)
      ? row.roles.filter((r): r is string => typeof r === "string")
      : [],
    active: row.active,
  };
}
