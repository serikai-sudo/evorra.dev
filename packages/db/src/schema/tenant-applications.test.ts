import { getTableConfig } from "drizzle-orm/pg-core";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { tenantApplications } from "./tenant-applications";

/**
 * The tenant application register, migration 0012.
 *
 * The real verification is live SQL against PostgreSQL, where every CHECK, the partial index, the
 * rule and both triggers are exercised in each direction. These tests exist so that a rename, a
 * dropped guard or a loosened predicate fails in the gate rather than on a deployment.
 */

const migration = (name: string): string =>
  readFileSync(fileURLToPath(new URL(`../../migrations/${name}`, import.meta.url)), "utf8");

const MIGRATION = migration("0012_tenant_applications.sql");

/** 0005 owns `workspaces`, whose slug predicate this table has to agree with. */
const AGENT_TABLES = migration("0005_agent_tables.sql");

/** The migration with its `--` comments removed: claims about statements, not about prose. */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

/** Every CHECK this table carries, in the order the schema file states them. */
const CONSTRAINTS = [
  "tenant_applications_id_shape",
  "tenant_applications_applicant_sub_canonical",
  "tenant_applications_org_legal_name_shape",
  "tenant_applications_org_country_iso",
  "tenant_applications_org_identifier_type_known",
  "tenant_applications_org_identifier_value_shape",
  "tenant_applications_kz_bin_digits",
  "tenant_applications_requested_workspace_slug",
  "tenant_applications_state_known",
  "tenant_applications_decision_outcome_known",
  "tenant_applications_decided_at_matches_state",
  "tenant_applications_provisioned_matches_outcome",
  "tenant_applications_expires_after_created",
  "tenant_applications_created_at_ms",
  "tenant_applications_decided_at_ms",
  "tenant_applications_expires_at_ms",
] as const;

/** The columns an UPDATE may never touch; the guard trigger names exactly these. */
const IMMUTABLE_COLUMNS = [
  "id",
  "applicant_sub",
  "org_legal_name",
  "org_country",
  "org_identifier_type",
  "org_identifier_value",
  "requested_workspace_slug",
  "created_at",
  "expires_at",
] as const;

/** The columns a decision writes; the guard trigger must not name any of them. */
const DECISION_COLUMNS = ["state", "decision_outcome", "decided_at", "provisioned_workspace_id"];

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

/** The values of a `col in ('a', 'b')` list, from the line a named CHECK or index occupies. */
function valueList(line: string): readonly string[] {
  const match = /in \(([^)]*)\)/.exec(line);
  if (match === null) {
    throw new Error(`no value list in: ${line}`);
  }
  const [, body] = match;
  if (body === undefined) {
    throw new Error(`empty value list in: ${line}`);
  }
  return body.split(", ").map((value) => value.replaceAll("'", ""));
}

describe("tenant_applications", () => {
  it("is one table with the columns the writers name", () => {
    const config = getTableConfig(tenantApplications);
    expect(config.name).toBe("tenant_applications");
    const columns = new Map(config.columns.map((column) => [column.name, column]));
    expect([...columns.keys()].sort()).toEqual([
      "applicant_sub",
      "created_at",
      "decided_at",
      "decision_outcome",
      "expires_at",
      "id",
      "org_country",
      "org_identifier_type",
      "org_identifier_value",
      "org_legal_name",
      "provisioned_workspace_id",
      "requested_workspace_slug",
      "state",
    ]);
    for (const column of config.columns) {
      expect(column.name, column.name).toMatch(/^[a-z][a-z0-9_]*$/);
    }
    // Three nullable columns, and they are the three a decision fills: what, when and where.
    for (const name of ["decision_outcome", "decided_at", "provisioned_workspace_id"]) {
      expect(columns.get(name)?.notNull, name).toBe(false);
    }
    // Everything else is the application as it was submitted.
    for (const name of [
      "id",
      "applicant_sub",
      "org_legal_name",
      "org_country",
      "org_identifier_type",
      "org_identifier_value",
      "requested_workspace_slug",
      "state",
      "created_at",
      "expires_at",
    ]) {
      expect(columns.get(name)?.notNull, name).toBe(true);
    }
    // The writer sets the expiry from its own clock, so the column must not have a default: the
    // database has no lifetime of its own to apply.
    expect(columns.get("expires_at")?.hasDefault).toBe(false);
    expect(columns.get("created_at")?.hasDefault).toBe(true);
    expect(columns.get("state")?.hasDefault).toBe(true);
    expect(MIGRATION).toContain(`"state" text DEFAULT 'submitted' NOT NULL`);
  });

  it("states every date to the millisecond", () => {
    const config = getTableConfig(tenantApplications);
    const dates = config.columns.filter((column) => column.columnType === "PgTimestamp");
    expect(dates.map((column) => column.name).sort()).toEqual([
      "created_at",
      "decided_at",
      "expires_at",
    ]);
    for (const column of dates) {
      // A finer value could hide an edit that an ISO 8601 rendering would not show.
      expect(MIGRATION, column.name).toContain(
        `"${config.name}"."${column.name}" = date_trunc('milliseconds', "${config.name}"."${column.name}")`,
      );
    }
  });

  it("states its sixteen constraints once each", () => {
    expect(CONSTRAINTS).toHaveLength(16);
    expect(new Set(CONSTRAINTS).size).toBe(CONSTRAINTS.length);
    for (const name of CONSTRAINTS) {
      expect(occurrences(MIGRATION, `CONSTRAINT "${name}" CHECK (`), name).toBe(1);
    }
    // No CHECK beyond the sixteen: a predicate added without a test is a predicate nobody read.
    expect(occurrences(MIGRATION, "CONSTRAINT ")).toBe(CONSTRAINTS.length + 1);
    expect(MIGRATION).toContain(`ADD CONSTRAINT "tenant_applications_provisioned_workspace_id_`);
  });

  it("states each single-line predicate in full", () => {
    const expected: readonly [string, string][] = [
      ["tenant_applications_id_shape", `"tenant_applications"."id" ~ '^app_[A-Za-z0-9_-]{22}$'`],
      ["tenant_applications_org_country_iso", `"tenant_applications"."org_country" ~ '^[A-Z]{2}$'`],
      [
        "tenant_applications_org_identifier_type_known",
        `"tenant_applications"."org_identifier_type" in ('kz_bin', 'generic')`,
      ],
      // Conditional on purpose: `generic` leaves a door open for a non-KZ jurisdiction without
      // loosening the twelve digits for `kz_bin`.
      [
        "tenant_applications_kz_bin_digits",
        `("tenant_applications"."org_identifier_type" <> 'kz_bin') or ("tenant_applications"."org_identifier_value" ~ '^[0-9]{12}$')`,
      ],
      [
        "tenant_applications_state_known",
        `"tenant_applications"."state" in ('submitted', 'collecting', 'decided', 'provisioned', 'archived')`,
      ],
      [
        "tenant_applications_decision_outcome_known",
        `"tenant_applications"."decision_outcome" is null or "tenant_applications"."decision_outcome" in ('auto_approve', 'auto_decline', 'manual_approve', 'manual_decline')`,
      ],
      [
        "tenant_applications_expires_after_created",
        `"tenant_applications"."expires_at" > "tenant_applications"."created_at"`,
      ],
    ];
    for (const [name, predicate] of expected) {
      expect(MIGRATION, name).toContain(`CONSTRAINT "${name}" CHECK (${predicate})`);
    }
  });

  it("states each multi-line predicate line by line", () => {
    // One identity, one spelling: the rule `operator_accounts`, `operator_invites` and
    // `memberships` all hold. The partial index decides whether an address already has a live
    // application by comparing two of these strings.
    for (const fragment of [
      `length("tenant_applications"."applicant_sub") between 1 and 256`,
      `"tenant_applications"."applicant_sub" = lower("tenant_applications"."applicant_sub")`,
      `"tenant_applications"."applicant_sub" = normalize("tenant_applications"."applicant_sub", NFC)`,
      `"tenant_applications"."applicant_sub" !~ '[[:space:]]'`,
    ]) {
      expect(MIGRATION, fragment).toContain(fragment);
    }

    // The two free-text columns, bounded and without control or invisible characters. The
    // invisible-character class is compared against the rendering 0005 already carries rather than
    // restated, so that this file holds none of those characters itself.
    const reference = invisibleClassOf(AGENT_TABLES, `"workspaces"."name"`);
    expect(reference).toContain("!~ '[");
    for (const [column, bound] of [
      ["org_legal_name", 256],
      ["org_identifier_value", 64],
    ] as const) {
      expect(MIGRATION, column).toContain(
        `length("tenant_applications"."${column}") between 1 and ${String(bound)}`,
      );
      expect(MIGRATION, column).toContain(`"tenant_applications"."${column}" !~ '[[:cntrl:]]'`);
      expect(invisibleClassOf(MIGRATION, `"tenant_applications"."${column}"`), column).toBe(
        reference,
      );
    }

    // Decided and undecided are one fact in three columns, and both halves are stated: an instant
    // without an outcome, or an outcome without an instant, is not a row this table can hold. The
    // parentheses are load-bearing — `IN` binds looser than `=`, so without them the comparison
    // would parse the wrong way round.
    for (const column of ["decided_at", "decision_outcome"]) {
      expect(MIGRATION, column).toContain(
        `("tenant_applications"."state" in ('decided', 'provisioned')) = ("tenant_applications"."${column}" is not null)`,
      );
    }

    // A workspace exists for an approval and for nothing else, in both directions.
    expect(MIGRATION).toContain(
      `("tenant_applications"."state" <> 'provisioned' or "tenant_applications"."decision_outcome" in ('auto_approve', 'manual_approve'))`,
    );
    expect(MIGRATION).toContain(
      `("tenant_applications"."provisioned_workspace_id" is not null) = ("tenant_applications"."state" = 'provisioned')`,
    );
  });

  it("asks only for a slug `workspaces` would accept", () => {
    // Two migrations restate `SLUG_PATTERN` and `SLUG_MAX_LENGTH` in SQL. Comparing the real text
    // in both files is a stronger drift guard than importing the constant: an approval whose slug
    // the workspace table refuses would be an approval that cannot be provisioned.
    const facts = (source: string, name: string): readonly [string, string] => {
      const line = constraintLine(source, name);
      const match = /~ ('[^']+') and length\("[a-z_]+"\."[a-z_]+"\) <= (\d+)/.exec(line);
      if (match === null) {
        throw new Error(`no slug predicate in ${name}`);
      }
      const [, pattern, bound] = match;
      if (pattern === undefined || bound === undefined) {
        throw new Error(`incomplete slug predicate in ${name}`);
      }
      return [pattern, bound];
    };
    expect(facts(MIGRATION, "tenant_applications_requested_workspace_slug")).toEqual(
      facts(AGENT_TABLES, "workspaces_id_slug"),
    );
    expect(facts(MIGRATION, "tenant_applications_requested_workspace_slug")).toEqual([
      "'^[a-z0-9]+(-[a-z0-9]+)*$'",
      "63",
    ]);
  });

  it("holds one live application per address, and the index is partial for that reason", () => {
    // A decided, provisioned or archived row must stay in the table and must not block a later
    // attempt — so this cannot be a plain unique constraint.
    expect(MIGRATION).toContain(
      `CREATE UNIQUE INDEX "tenant_applications_active_applicant_key" ON "tenant_applications" USING btree ("applicant_sub") WHERE "tenant_applications"."state" in ('submitted', 'collecting')`,
    );
    expect(occurrences(MIGRATION, "CREATE UNIQUE INDEX")).toBe(1);
  });

  it("lets an archived application carry no outcome, and the three state groups partition", () => {
    // Deliberately not a CHECK: an application that expired before anybody decided has no outcome
    // to state, and requiring one would make expiry unrecordable. The groups are read out of the
    // SQL so that a sixth state cannot be added without joining one of them.
    const all = valueList(constraintLine(MIGRATION, "tenant_applications_state_known"));
    const decided = valueList(
      constraintLine(MIGRATION, "tenant_applications_decided_at_matches_state"),
    );
    const active = valueList(line(MIGRATION, `CREATE UNIQUE INDEX "tenant_applications_active`));

    expect(all).toEqual(["submitted", "collecting", "decided", "provisioned", "archived"]);
    expect(decided).toEqual(["decided", "provisioned"]);
    expect(active).toEqual(["submitted", "collecting"]);
    // Total and disjoint: every state belongs to exactly one group, and `archived` is the one that
    // belongs to neither of the other two — which is precisely why it carries no outcome.
    expect([...active, ...decided, "archived"].sort()).toEqual([...all].sort());
    expect(decided).not.toContain("archived");
    expect(active).not.toContain("archived");
  });

  it("names the workspace it provisioned, and nothing about operators", () => {
    // No cascade: a tenant is suspended rather than deleted (`workspaces.status`).
    expect(MIGRATION).toContain(
      `FOREIGN KEY ("provisioned_workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action`,
    );
    expect(occurrences(STATEMENTS, "FOREIGN KEY")).toBe(1);
    // The applicant is not an operator of this deployment. `operator_invites_roles_invitable`
    // refuses `admin` with a CHECK because that path has a column that could carry it; here the
    // equivalent protection is that no such column exists.
    for (const absent of ["operator_accounts", "operator_invites", "memberships", "roles"]) {
      expect(STATEMENTS, absent).not.toContain(absent);
    }
  });

  it("is append-only except for the four columns a decision writes", () => {
    expect(MIGRATION).toContain(
      "CREATE RULE tenant_applications_no_delete AS ON DELETE TO tenant_applications DO INSTEAD NOTHING",
    );
    expect(MIGRATION).toContain("RAISE EXCEPTION 'tenant_applications is append-only'");
    expect(MIGRATION).toContain(
      "CREATE TRIGGER tenant_applications_no_truncate BEFORE TRUNCATE ON tenant_applications",
    );
    expect(MIGRATION).toContain(
      "RAISE EXCEPTION 'tenant_applications allows a change to state, decision_outcome, decided_at and provisioned_workspace_id only'",
    );
    expect(MIGRATION).toContain(
      "CREATE TRIGGER tenant_applications_decision_only BEFORE UPDATE ON tenant_applications",
    );
    expect(MIGRATION).toContain("FOR EACH ROW EXECUTE FUNCTION tenant_applications_guard_update()");

    // IS DISTINCT FROM, never `<>`: three columns here are nullable and `NULL <> NULL` is NULL,
    // which would leave the guard silently passing. Both other schema tests ban `<>` for this
    // reason.
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of IMMUTABLE_COLUMNS) {
      expect(MIGRATION, `guards ${column}`).toContain(
        `NEW.${column} IS DISTINCT FROM OLD.${column}`,
      );
    }
    expect(occurrences(MIGRATION, "IS DISTINCT FROM OLD.")).toBe(IMMUTABLE_COLUMNS.length);
    // The four columns an UPDATE may change are the four the guard does not name.
    for (const column of DECISION_COLUMNS) {
      expect(MIGRATION, `allows ${column}`).not.toContain(`NEW.${column}`);
    }
  });

  it("is additive: it creates its own table and alters nothing else", () => {
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "organizations",
      "operator_accounts",
      "policy_versions",
      "agent_versions",
      "tool_runs",
      "inbox_events",
      "outbox",
      "conversations",
      "agents",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
    // `workspaces` appears only as the target of the foreign key.
    expect(occurrences(STATEMENTS, "workspaces")).toBe(2);
    const altered = [...STATEMENTS.matchAll(/ALTER TABLE "([a-z_]+)"/g)].map((match) => match[1]);
    expect(new Set(altered)).toEqual(new Set(["tenant_applications"]));
    expect(STATEMENTS).not.toMatch(/\bDROP (TABLE|RULE|TRIGGER|FUNCTION|CONSTRAINT)\b/);
    expect([...STATEMENTS.matchAll(/CREATE TABLE "([a-z_]+)"/g)].map((match) => match[1])).toEqual([
      "tenant_applications",
    ]);
    // No PostgreSQL enum type: closed sets are CHECKs here, as `oneOf` renders them.
    expect(STATEMENTS).not.toContain("CREATE TYPE");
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
