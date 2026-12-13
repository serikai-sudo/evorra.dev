import { getTableConfig } from "drizzle-orm/pg-core";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { tenantApplicationSignals } from "./tenant-application-signals";

/**
 * The tenant application signal register, migration 0013.
 *
 * The real verification is live SQL against PostgreSQL, where every CHECK, both indexes, the rule
 * and both triggers are exercised in each direction. These tests exist so that a rename, a dropped
 * guard or a loosened predicate fails in the gate rather than on a deployment.
 */

const migration = (name: string): string =>
  readFileSync(fileURLToPath(new URL(`../../migrations/${name}`, import.meta.url)), "utf8");

const MIGRATION = migration("0013_tenant_application_signals.sql");

/** 0005 owns `workspaces`, whose `safeText` rendering this table's `source` has to agree with. */
const AGENT_TABLES = migration("0005_agent_tables.sql");

/** The migration with its `--` comments removed: claims about statements, not about prose. */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

/** Every CHECK this table carries, in the order the schema file states them. */
const CONSTRAINTS = [
  "tenant_application_signals_id_shape",
  "tenant_application_signals_application_id_shape",
  "tenant_application_signals_signal_kind_known",
  "tenant_application_signals_outcome_known",
  "tenant_application_signals_payload_is_object",
  "tenant_application_signals_source_shape",
  "tenant_application_signals_source_format",
  "tenant_application_signals_expires_after_collected",
  "tenant_application_signals_superseded_after_collected",
  "tenant_application_signals_collected_at_ms",
  "tenant_application_signals_expires_at_ms",
  "tenant_application_signals_superseded_at_ms",
] as const;

/** The columns an UPDATE may never touch; the guard trigger names exactly these. */
const IMMUTABLE_COLUMNS = [
  "id",
  "application_id",
  "signal_kind",
  "outcome",
  "payload",
  "source",
  "collected_at",
  "expires_at",
] as const;

const occurrences = (source: string, needle: string): number => source.split(needle).length - 1;

/** The statement text from a marker to the end of the line it starts on. */
function line(source: string, marker: string): string {
  const start = source.indexOf(marker);
  if (start === -1) {
    throw new Error(`not in the migration: ${marker}`);
  }
  const end = source.indexOf("\n", start);
  return source.slice(start, end === -1 ? source.length : end);
}

/** The first line a named CHECK occupies. */
const constraintLine = (source: string, name: string): string =>
  line(source, `CONSTRAINT "${name}" CHECK (`);

/**
 * The `safeText` predicate that forbids zero-width and bidi characters, for one qualified column,
 * with the column name blanked so that two tables' renderings can be compared.
 *
 * Read out of a migration rather than written here: a literal would put the very characters it
 * forbids into this file, which is the trap `agent-columns.ts` documents having fallen into.
 */
function invisibleClassOf(source: string, qualified: string): string {
  const found = source
    .split("\n")
    .map((text) => text.trim())
    .filter((text) => text.includes(`${qualified} !~ `) && !text.includes("[[:cntrl:]]"));
  if (found.length !== 1) {
    throw new Error(`${String(found.length)} invisible-character predicates for ${qualified}`);
  }
  return (found[0] ?? "").replace(qualified, "<column>").replace(/\)*,?$/u, "");
}

/** The values of a `col in ('a', 'b')` list, from the line a named CHECK occupies. */
function valueList(text: string): readonly string[] {
  const match = /in \(([^)]*)\)/.exec(text);
  if (match === null) {
    throw new Error(`no value list in: ${text}`);
  }
  const [, body] = match;
  if (body === undefined) {
    throw new Error(`empty value list in: ${text}`);
  }
  return body.split(", ").map((value) => value.replaceAll("'", ""));
}

describe("tenant_application_signals", () => {
  it("is one table with the columns the collectors name", () => {
    const config = getTableConfig(tenantApplicationSignals);
    expect(config.name).toBe("tenant_application_signals");
    const columns = new Map(config.columns.map((column) => [column.name, column]));
    expect([...columns.keys()].sort()).toEqual([
      "application_id",
      "collected_at",
      "expires_at",
      "id",
      "outcome",
      "payload",
      "signal_kind",
      "source",
      "superseded_at",
    ]);
    for (const column of config.columns) {
      expect(column.name, column.name).toMatch(/^[a-z][a-z0-9_]*$/);
    }
    // One nullable column, and NULL in it is what "active" means.
    expect(columns.get("superseded_at")?.notNull).toBe(false);
    // Everything else is the reading as the collector produced it.
    for (const name of [
      "id",
      "application_id",
      "signal_kind",
      "outcome",
      "payload",
      "source",
      "collected_at",
      "expires_at",
    ]) {
      expect(columns.get(name)?.notNull, name).toBe(true);
    }
    // The collector sets the expiry from its own clock, and the lifetime differs per kind, so the
    // column must not have a default: the database has none of its own to apply.
    expect(columns.get("expires_at")?.hasDefault).toBe(false);
    expect(columns.get("superseded_at")?.hasDefault).toBe(false);
    expect(columns.get("collected_at")?.hasDefault).toBe(true);
    // A reading whose outcome needs no detail is ordinary and should not have to state emptiness.
    expect(columns.get("payload")?.hasDefault).toBe(true);
    expect(MIGRATION).toContain(`"payload" jsonb DEFAULT '{}'::jsonb NOT NULL`);
  });

  it("states every date to the millisecond", () => {
    const config = getTableConfig(tenantApplicationSignals);
    const dates = config.columns.filter((column) => column.columnType === "PgTimestamp");
    expect(dates.map((column) => column.name).sort()).toEqual([
      "collected_at",
      "expires_at",
      "superseded_at",
    ]);
    for (const column of dates) {
      // A finer value could hide an edit that an ISO 8601 rendering would not show.
      expect(MIGRATION, column.name).toContain(
        `"${config.name}"."${column.name}" = date_trunc('milliseconds', "${config.name}"."${column.name}")`,
      );
    }
  });

  it("states its twelve constraints once each", () => {
    expect(CONSTRAINTS).toHaveLength(12);
    expect(new Set(CONSTRAINTS).size).toBe(CONSTRAINTS.length);
    for (const name of CONSTRAINTS) {
      expect(occurrences(MIGRATION, `CONSTRAINT "${name}" CHECK (`), name).toBe(1);
    }
    // No CHECK beyond the twelve: a predicate added without a test is a predicate nobody read. The
    // extra `CONSTRAINT ` is the foreign key.
    expect(occurrences(MIGRATION, "CONSTRAINT ")).toBe(CONSTRAINTS.length + 1);
  });

  it("states each single-line predicate in full", () => {
    const self = `"tenant_application_signals"`;
    const expected: readonly [string, string][] = [
      ["tenant_application_signals_id_shape", `${self}."id" ~ '^sig_[A-Za-z0-9_-]{22}$'`],
      // The parent's shape, restated in addition to the foreign key and not instead of it — as
      // 0012 restates the slug predicate `workspaces` already enforces.
      [
        "tenant_application_signals_application_id_shape",
        `${self}."application_id" ~ '^app_[A-Za-z0-9_-]{22}$'`,
      ],
      [
        "tenant_application_signals_signal_kind_known",
        `${self}."signal_kind" in ('kz_bvu_registry', 'ofac_sdn', 'domain_whois', 'email_mx', 'corporate_website')`,
      ],
      [
        "tenant_application_signals_outcome_known",
        `${self}."outcome" in ('match', 'no_match', 'inconclusive', 'error')`,
      ],
      // A mapping, not a scalar and not an array: an admission policy reads `payload.<field>`, and
      // against anything else that lookup never resolves rather than failing loudly.
      [
        "tenant_application_signals_payload_is_object",
        `jsonb_typeof(${self}."payload") = 'object'`,
      ],
      // `collector:version`, so a v2 reading cannot stand in for the v1 one a decision used.
      [
        "tenant_application_signals_source_format",
        `${self}."source" ~ '^[a-z][a-z0-9_]*:v[0-9]+$'`,
      ],
      [
        "tenant_application_signals_expires_after_collected",
        `${self}."expires_at" > ${self}."collected_at"`,
      ],
      // The supersede chain is read in the order of its own timestamps. `>=`, because a reading
      // collected and replaced inside one millisecond is legal.
      [
        "tenant_application_signals_superseded_after_collected",
        `${self}."superseded_at" is null or ${self}."superseded_at" >= ${self}."collected_at"`,
      ],
    ];
    for (const [name, predicate] of expected) {
      expect(MIGRATION, name).toContain(`CONSTRAINT "${name}" CHECK (${predicate})`);
    }
  });

  it("holds the two closed sets a policy is written against", () => {
    // Read out of the SQL rather than restated from the module: the CHECK is the source of truth,
    // and a kind the database has not been told about is a reading no policy can resolve.
    const kinds = valueList(
      constraintLine(MIGRATION, "tenant_application_signals_signal_kind_known"),
    );
    const outcomes = valueList(
      constraintLine(MIGRATION, "tenant_application_signals_outcome_known"),
    );
    expect(kinds).toEqual([
      "kz_bvu_registry",
      "ofac_sdn",
      "domain_whois",
      "email_mx",
      "corporate_website",
    ]);
    // `error` is a reading too: a screening that failed is not a clean one.
    expect(outcomes).toEqual(["match", "no_match", "inconclusive", "error"]);
    expect(new Set(kinds).size).toBe(kinds.length);
    expect(new Set(outcomes).size).toBe(outcomes.length);
    // Closed sets are CHECKs here, never a PostgreSQL enum type: extending an enum type needs its
    // own migration dance and this schema has no precedent for one.
    expect(STATEMENTS).not.toContain("CREATE TYPE");
  });

  it("bounds `source` with the same safeText rendering every other table uses", () => {
    const self = `"tenant_application_signals"."source"`;
    expect(MIGRATION).toContain(`length(${self}) between 1 and 128`);
    expect(MIGRATION).toContain(`${self} !~ '[[:cntrl:]]'`);
    // The invisible-character class is compared against the rendering 0005 already carries rather
    // than restated, so that this file holds none of those characters itself. It is also a drift
    // guard: if `safeText` ever stopped emitting the escape text, both renderings would change
    // together and a third table's hand-written copy would not.
    const reference = invisibleClassOf(AGENT_TABLES, `"workspaces"."name"`);
    expect(reference).toContain("!~ '[");
    expect(invisibleClassOf(MIGRATION, self)).toBe(reference);
  });

  it("holds one active signal of each kind per application, and the plain index is not redundant", () => {
    // Partial, because a superseded reading must stay in the table and must not block the next run
    // — a plain unique constraint would make re-collecting a signal impossible, which is what
    // supersede exists to allow.
    expect(MIGRATION).toContain(
      `CREATE UNIQUE INDEX "tenant_application_signals_active_kind_key" ON "tenant_application_signals" USING btree ("application_id","signal_kind") WHERE "tenant_application_signals"."superseded_at" is null`,
    );
    // Not redundant beside it: that index is partial, so it cannot serve "every signal this
    // application ever had, superseded ones included" — the read that reconstructs a decision.
    expect(MIGRATION).toContain(
      `CREATE INDEX "tenant_application_signals_application_id_idx" ON "tenant_application_signals" USING btree ("application_id")`,
    );
    expect(occurrences(MIGRATION, "CREATE UNIQUE INDEX")).toBe(1);
    expect(occurrences(MIGRATION, "CREATE INDEX")).toBe(1);
  });

  it("names its application, with a constraint name PostgreSQL will not truncate", () => {
    // No cascade: the parent swallows DELETE through a rule, so a cascade would be unreachable code
    // describing a deletion that cannot happen.
    const name = "tenant_application_signals_application_fk";
    expect(MIGRATION).toContain(
      `ADD CONSTRAINT "${name}" FOREIGN KEY ("application_id") REFERENCES "public"."tenant_applications"("id") ON DELETE no action ON UPDATE no action`,
    );
    // Named explicitly for this reason: drizzle-kit would have produced
    // `tenant_application_signals_application_id_tenant_applications_id_fk`, 67 bytes, and
    // PostgreSQL truncates identifiers at 63 — so the migration file would state a name the
    // catalogue does not hold.
    expect(Buffer.byteLength(name)).toBeLessThanOrEqual(63);
    expect(occurrences(STATEMENTS, "FOREIGN KEY")).toBe(1);
    // Nothing here names an operator, a role or a workspace: a signal is a reading about an
    // applicant nobody on this deployment has met, and approving one provisions a tenant rather
    // than minting a platform operator.
    for (const absent of ["operator_accounts", "operator_memberships", "memberships", "roles"]) {
      expect(STATEMENTS, absent).not.toContain(absent);
    }
  });

  it("is append-only, and `superseded_at` is written once", () => {
    expect(MIGRATION).toContain(
      "CREATE RULE tenant_application_signals_no_delete AS ON DELETE TO tenant_application_signals DO INSTEAD NOTHING",
    );
    expect(MIGRATION).toContain("RAISE EXCEPTION 'tenant_application_signals is append-only'");
    expect(MIGRATION).toContain(
      "CREATE TRIGGER tenant_application_signals_no_truncate BEFORE TRUNCATE ON tenant_application_signals",
    );
    expect(MIGRATION).toContain(
      "CREATE TRIGGER tenant_application_signals_supersede_only BEFORE UPDATE ON tenant_application_signals",
    );
    expect(MIGRATION).toContain(
      "FOR EACH ROW EXECUTE FUNCTION tenant_application_signals_guard_update()",
    );

    // The first refusal: a superseded row accepts no UPDATE at all, not merely none that would
    // change that column. Without it the supersede chain could be rewound and a replaced reading
    // could be made active again.
    expect(MIGRATION).toContain("IF OLD.superseded_at IS NOT NULL THEN");
    expect(MIGRATION).toContain(
      "RAISE EXCEPTION 'tenant_application_signals: superseded_at is set once'",
    );
    // The second: everything the collector produced is immutable.
    expect(MIGRATION).toContain(
      "RAISE EXCEPTION 'tenant_application_signals allows a change to superseded_at only'",
    );

    // IS DISTINCT FROM, never `<>`: `superseded_at` is nullable and `NULL <> NULL` is NULL, which
    // would leave the guard silently passing. Every other schema test bans `<>` for this reason.
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of IMMUTABLE_COLUMNS) {
      expect(MIGRATION, `guards ${column}`).toContain(
        `NEW.${column} IS DISTINCT FROM OLD.${column}`,
      );
    }
    expect(occurrences(MIGRATION, "IS DISTINCT FROM OLD.")).toBe(IMMUTABLE_COLUMNS.length);
    // The one column an UPDATE may write is the one the comparison list does not name.
    expect(MIGRATION).not.toContain("NEW.superseded_at");
  });

  it("is additive: it creates its own table and alters nothing else", () => {
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "organizations",
      "organization_applications",
      "policy_versions",
      "role_change_proposals",
      "operator_invites",
      "agent_versions",
      "tool_runs",
      "inbox_events",
      "outbox",
      "conversations",
      "agents",
      "workspaces",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
    // `tenant_applications` appears once, as the target of the foreign key. It is not a substring
    // of this table's own name — `tenant_application_signals` carries `_signals` where the parent
    // carries `s` — so this count is meaningful.
    expect(occurrences(STATEMENTS, "tenant_applications")).toBe(1);
    const altered = [...STATEMENTS.matchAll(/ALTER TABLE "([a-z_]+)"/g)].map((match) => match[1]);
    expect(new Set(altered)).toEqual(new Set(["tenant_application_signals"]));
    expect(STATEMENTS).not.toMatch(/\bDROP (TABLE|RULE|TRIGGER|FUNCTION|CONSTRAINT)\b/);
    expect([...STATEMENTS.matchAll(/CREATE TABLE "([a-z_]+)"/g)].map((match) => match[1])).toEqual([
      "tenant_application_signals",
    ]);
  });

  it("is readable: no invisible or control characters in the file", () => {
    // Checked by code point rather than by a character class, because a class written here would
    // put the very characters it forbids into this file.
    const offending: string[] = [];
    for (let index = 0; index < MIGRATION.length; index += 1) {
      const code = MIGRATION.charCodeAt(index);
      const invisible =
        (code >= 0x20_0b && code <= 0x20_0f) ||
        (code >= 0x20_2a && code <= 0x20_2e) ||
        (code >= 0x20_66 && code <= 0x20_69) ||
        code === 0xfe_ff;
      const control = code === 0x7f || (code < 0x20 && code !== 0x0a && code !== 0x09);
      if (invisible || control) {
        offending.push(`${String(index)}:${code.toString(16)}`);
      }
    }
    expect(offending).toEqual([]);
  });
});
