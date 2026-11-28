import { sql, type SQL } from "drizzle-orm";
import { check, timestamp, type PgColumn } from "drizzle-orm/pg-core";

/**
 * The column shapes the agent tables share. One place, because eight tables repeat them and a
 * timestamp that lost its millisecond truncation in one of them would be the one place an edit
 * could hide — the same reason `audit_events` pins its precision in a CHECK.
 *
 * Deliberately not applied to the tables that existed before these: `audit_events`,
 * `audit_checkpoints`, `operator_accounts`, `policy_versions` and `organizations` are untouched by
 * this step, and rewriting their columns through a helper would change migrations 0000-0004.
 */

/**
 * Identifiers of operational rows: no whitespace, no control characters, no bidi marks. These ids
 * travel into URLs, trace fields and the operational journal an operator reads, so an id carrying
 * a newline or an override mark would corrupt that reading. 128 characters is far above any id
 * this system generates and far below anything that would bloat an index.
 */
export const ID_PATTERN = "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$";

/** A timestamp stored to the millisecond, as every dated column in this schema is. */
export function msTimestamp(name: string): ReturnType<typeof timestamp> {
  return timestamp(name, { withTimezone: true, mode: "date" })
    .notNull()
    .default(sql`date_trunc('milliseconds', now())`);
}

/** A finer value than a millisecond could hide an edit that an ISO 8601 rendering would not show. */
export function msPrecision(constraintName: string, column: PgColumn): ReturnType<typeof check> {
  return check(constraintName, sql`${column} = date_trunc('milliseconds', ${column})`);
}

/** A closed set of values, as a CHECK rather than a PostgreSQL enum type: extending an enum type
 * needs its own migration dance, and this schema has no precedent for one. */
export function oneOf(column: PgColumn, values: readonly string[]): SQL {
  const list = sql.join(
    values.map((value) => sql.raw(`'${value}'`)),
    sql`, `,
  );
  return sql`${column} in (${list})`;
}

/** An identifier column's shape, used by every `id` and every reference to one. */
export function idShape(constraintName: string, column: PgColumn): ReturnType<typeof check> {
  return check(constraintName, sql`${column} ~ ${sql.raw(`'${ID_PATTERN}'`)}`);
}

/**
 * Zero-width and bidi characters, as escapes PostgreSQL's own regex engine resolves — measured:
 * the class matches U+200B, U+202E and U+FEFF and leaves `user-1.x:2` and `Алматы` alone.
 *
 * The backslashes are doubled so that the **generated SQL** carries the escape text rather than
 * the invisible character itself. Written singly, TypeScript resolves the escape first and the
 * migration file ends up holding real zero-width characters inside a bracket expression: correct
 * SQL that no reviewer can read, in a file whose whole purpose is being read. (This very comment
 * had the bug it describes, with a literal zero-width space between the backticks.)
 */
const INVISIBLE_CLASS = "'[\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069\\ufeff]'";

/** Free text an operator typed: bounded, non-empty, and without control or invisible characters. */
export function safeText(
  constraintName: string,
  column: PgColumn,
  maxLength: number,
): ReturnType<typeof check> {
  return check(
    constraintName,
    sql`length(${column}) between 1 and ${sql.raw(String(maxLength))}
      and ${column} !~ '[[:cntrl:]]'
      and ${column} !~ ${sql.raw(INVISIBLE_CLASS)}`,
  );
}
