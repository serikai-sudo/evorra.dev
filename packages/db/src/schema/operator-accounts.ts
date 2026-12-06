import { sql } from "drizzle-orm";
import {
  boolean,
  check,
  customType,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";

/** `bytea` <-> `Uint8Array`, as in `audit-events.ts` (its copy is module-private there). */
const bytea = customType<{ data: Uint8Array; driverData: Buffer }>({
  dataType: () => "bytea",
  toDriver: (value) => Buffer.from(value),
  fromDriver: (value) => new Uint8Array(value),
});

/**
 * The people allowed to change the bank's access policy (domain 20). Until this table exists,
 * every policy change in the control plane is anonymous: no identity, no second person, no trace.
 *
 * Both secrets are stored so that reading the row is not enough. The password is a self-describing
 * scrypt record, and the TOTP seed is encrypted under a key that lives only in the environment
 * (`@mcpshield/identity`, `wrapTotpSecret`), so `SELECT` on this table does not let anyone mint
 * codes. Neither value is ever written to an audit event or a log.
 *
 * Append-only in the directions that matter: DELETE is swallowed and TRUNCATE raises, as for
 * `audit_events`, so an operator who ever acted stays in the record that policy versions point at.
 * UPDATE is **not** swallowed, because revoking an operator has to work; a hand-written trigger in
 * migration 0003 (replaced in 0006) allows a change to `active` alone and raises on any other
 * column, which keeps the credentials immutable without silently discarding a deactivation.
 *
 * Since migration 0006 the same table also holds the accounts of the hosted demo (Google sign-in
 * and email self-signup): `provider` names how a row authenticates and `mfa_required` whether a
 * correct password must be followed by a code. Both are immutable, like the credentials, because
 * flipping `mfa_required` on an operator's row would be an MFA bypass with a single UPDATE.
 */
export const operatorAccounts = pgTable(
  "operator_accounts",
  {
    /** Stable identity of the operator; what every audit event and policy version names. */
    sub: text("sub").primaryKey(),
    email: text("email").notNull(),
    /**
     * `scrypt$cost$blockSize$parallelization$salt$hash` for a password account; the literal
     * `oauth:google` for a Google account, which has no password here. Never the password.
     */
    passwordHash: text("password_hash").notNull(),
    /**
     * The TOTP seed, encrypted: `salt | iv | tag | ciphertext`. NULL for an account that holds no
     * second factor (hosted demo accounts); a CHECK ties that to `mfa_required`.
     */
    totpSecret: bytea("totp_secret"),
    /** How the row authenticates: `password` (with or without TOTP) or `google`. Immutable. */
    provider: text("provider").notNull().default("password"),
    /** Whether a correct password must be followed by a TOTP code. Immutable. */
    mfaRequired: boolean("mfa_required").notNull().default(true),
    /** The roles this operator holds, a non-empty subset of reviewer/operator/admin. */
    roles: jsonb("roles").notNull(),
    /** The only column an UPDATE may change. */
    active: boolean("active").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
  },
  (table) => [
    uniqueIndex("operator_accounts_email_key").on(table.email),
    check("operator_accounts_sub_length", sql`length(${table.sub}) between 1 and 256`),
    // One `@`, no whitespace, a dot in the domain: the same shape the operator token accepts.
    check(
      "operator_accounts_email_shape",
      sql`${table.email} ~ '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'`,
    ),
    // One identity, one spelling. Four eyes is decided by comparing two `sub` values, so
    // `a@bank.example` and `A@bank.example` must not be able to be two accounts for one human:
    // that human could approve their own policy change, and the signature would say two people
    // did. The same rule holds in the operator token's `sub` and in the signed policy version.
    // `lower` and `normalize` are both immutable, so both are allowed in a CHECK (measured).
    check("operator_accounts_sub_is_email", sql`${table.sub} = ${table.email}`),
    check(
      "operator_accounts_email_canonical",
      sql`${table.email} = lower(${table.email}) and ${table.email} = normalize(${table.email}, NFC)`,
    ),
    check("operator_accounts_provider_known", sql`${table.provider} in ('password', 'google')`),
    // The hash column holds what the provider needs and nothing else: a Google row cannot carry
    // a usable scrypt record, and a password row cannot carry the Google marker.
    check(
      "operator_accounts_password_hash_scheme",
      sql`(${table.provider} = 'password' and ${table.passwordHash} ~ '^scrypt\\$')
        or (${table.provider} = 'google' and ${table.passwordHash} = 'oauth:google')`,
    ),
    check(
      "operator_accounts_totp_secret_length",
      sql`${table.totpSecret} is null or octet_length(${table.totpSecret}) between 45 and 1024`,
    ),
    // One fact, two columns: an account requires a second factor exactly when it holds a seed.
    check(
      "operator_accounts_mfa_matches_secret",
      sql`${table.mfaRequired} = (${table.totpSecret} is not null)`,
    ),
    // A non-empty array of known roles, with nothing else in it. Expressed with jsonb
    // containment because PostgreSQL refuses a subquery in a CHECK constraint (measured), and
    // `<@` is exactly "every element of the left side appears on the right".
    check(
      "operator_accounts_roles_known",
      sql`jsonb_typeof(${table.roles}) = 'array'
        and jsonb_array_length(${table.roles}) between 1 and 3
        and ${table.roles} <@ '["reviewer", "operator", "admin"]'::jsonb`,
    ),
    check(
      "operator_accounts_created_at_ms",
      sql`${table.createdAt} = date_trunc('milliseconds', ${table.createdAt})`,
    ),
  ],
).enableRLS();

export type OperatorAccountRow = typeof operatorAccounts.$inferSelect;
export type NewOperatorAccountRow = typeof operatorAccounts.$inferInsert;
