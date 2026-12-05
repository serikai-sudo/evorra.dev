import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { getTableConfig } from "drizzle-orm/pg-core";
import { describe, expect, it } from "vitest";

import { roleChangeProposals } from "./role-change-proposals";

/**
 * The role-change register, migration 0009.
 *
 * The real verification is live SQL against PostgreSQL, where every CHECK, the partial index, the
 * rule and both triggers are exercised in both directions. These tests exist so that a rename, a
 * dropped guard or a silently widened constraint fails in the gate rather than on a deployment —
 * and so that the one column this migration had to let go of stays the only one.
 */

const MIGRATION = readFileSync(
  fileURLToPath(new URL("../../migrations/0009_role_change_proposals.sql", import.meta.url)),
  "utf8",
);

/** The migration with its `--` comments removed: claims about statements, not about prose. */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

describe("role_change_proposals", () => {
  it("is one table with the columns the writers name", () => {
    const config = getTableConfig(roleChangeProposals);
    expect(config.name).toBe("role_change_proposals");
    const columns = new Map(config.columns.map((column) => [column.name, column]));
    expect([...columns.keys()].sort()).toEqual([
      "approver_sub",
      "cancelled_by",
      "created_at",
      "decided_at",
      "from_roles",
      "id",
      "proposer_sub",
      "state",
      "subject_sub",
      "to_roles",
      "workspace_id",
    ]);
    for (const column of config.columns) {
      expect(column.name, column.name).toMatch(/^[a-z][a-z0-9_]*$/);
    }
    // The three nullable columns are the three a decision fills in. Everything else identifies
    // the proposal and is known the moment it is made.
    for (const name of ["approver_sub", "cancelled_by", "decided_at"]) {
      expect(columns.get(name)?.notNull, name).toBe(false);
    }
    for (const name of [
      "id",
      "proposer_sub",
      "subject_sub",
      "from_roles",
      "to_roles",
      "state",
      "created_at",
    ]) {
      expect(columns.get(name)?.notNull, name).toBe(true);
    }
    expect(columns.get("state")?.hasDefault).toBe(true);
    expect(columns.get("created_at")?.hasDefault).toBe(true);
  });

  it("states every date to the millisecond", () => {
    const config = getTableConfig(roleChangeProposals);
    const dates = config.columns.filter((column) => column.columnType === "PgTimestamp");
    expect(dates.map((column) => column.name).sort()).toEqual(["created_at", "decided_at"]);
    for (const column of dates) {
      // A finer value could hide an edit that an ISO 8601 rendering would not show.
      expect(MIGRATION, column.name).toContain(
        `"${config.name}"."${column.name}" = date_trunc('milliseconds', "${config.name}"."${column.name}")`,
      );
    }
  });

  it("holds four eyes in the schema, not only in the writer", () => {
    // Exactly as `policy_versions_four_eyes` does it: no amount of application error lets one
    // person approve their own proposal, because the row cannot exist.
    expect(MIGRATION).toContain(
      `CONSTRAINT "role_change_proposals_four_eyes" CHECK ("role_change_proposals"."approver_sub" is null or "role_change_proposals"."approver_sub" <> "role_change_proposals"."proposer_sub")`,
    );
  });

  it("states the remaining constraints once each", () => {
    const expected: readonly [string, string][] = [
      ["role_change_proposals_id_shape", `"role_change_proposals"."id" ~ '^rc_[A-Za-z0-9_-]{22}$'`],
      [
        "role_change_proposals_roles_differ",
        `"role_change_proposals"."from_roles" <> "role_change_proposals"."to_roles"`,
      ],
      [
        "role_change_proposals_state_known",
        `"role_change_proposals"."state" in ('pending', 'approved', 'cancelled')`,
      ],
      [
        "role_change_proposals_approver_matches_state",
        `("role_change_proposals"."state" = 'approved') = ("role_change_proposals"."approver_sub" is not null)`,
      ],
      [
        "role_change_proposals_cancelled_by_matches_state",
        `("role_change_proposals"."state" = 'cancelled') = ("role_change_proposals"."cancelled_by" is not null)`,
      ],
      [
        "role_change_proposals_decided_at_matches_state",
        `("role_change_proposals"."state" = 'pending') = ("role_change_proposals"."decided_at" is null)`,
      ],
    ];
    for (const [name, predicate] of expected) {
      expect(MIGRATION, name).toContain(`CONSTRAINT "${name}" CHECK (${predicate})`);
    }
    // One identity, one spelling, on both sides: four eyes is decided by comparing two of these
    // strings, so `a@bank.kz` and `A@bank.kz` must not be one person arriving as two. The rule
    // `operator_accounts`, `operator_invites` and `memberships` all hold.
    for (const column of ["proposer_sub", "subject_sub"]) {
      const self = `"role_change_proposals"."${column}"`;
      expect(MIGRATION, column).toContain(`length(${self}) between 1 and 256`);
      expect(MIGRATION, column).toContain(`${self} = lower(${self})`);
      expect(MIGRATION, column).toContain(`${self} = normalize(${self}, NFC)`);
      expect(MIGRATION, column).toContain(`${self} !~ '[[:space:]]'`);
    }
    // Both role sets mirror `operator_accounts.roles`. Containment, not a subquery: PostgreSQL
    // answers `cannot use subquery in check constraint`.
    for (const column of ["from_roles", "to_roles"]) {
      const self = `"role_change_proposals"."${column}"`;
      expect(MIGRATION, column).toContain(`jsonb_typeof(${self}) = 'array'`);
      expect(MIGRATION, column).toContain(`jsonb_array_length(${self}) between 1 and 3`);
      expect(MIGRATION, column).toContain(`${self} <@ '["reviewer", "operator", "admin"]'::jsonb`);
    }
  });

  it("holds one live proposal per person, and names everyone who touched it", () => {
    // Partial, because an approved or cancelled proposal must stay in the table and must not
    // block the next one — so this cannot be a plain unique constraint. It is also what settles a
    // race between two proposals for one account; the writer checks under its lock as well.
    expect(MIGRATION).toContain(
      `CREATE UNIQUE INDEX "role_change_proposals_pending_subject_key" ON "role_change_proposals" USING btree ("subject_sub") WHERE "role_change_proposals"."state" = 'pending'`,
    );
    // No cascade on any of the four: a proposal keeps naming its people after they are
    // deactivated, exactly as a policy version and an invitation do.
    for (const [column, constraint] of [
      ["proposer_sub", "role_change_proposals_proposer_sub_operator_accounts_sub_fk"],
      ["subject_sub", "role_change_proposals_subject_sub_operator_accounts_sub_fk"],
      ["approver_sub", "role_change_proposals_approver_sub_operator_accounts_sub_fk"],
      ["cancelled_by", "role_change_proposals_cancelled_by_operator_accounts_sub_fk"],
    ]) {
      expect(MIGRATION, column).toContain(
        `ADD CONSTRAINT "${String(constraint)}" FOREIGN KEY ("${String(column)}") REFERENCES "public"."operator_accounts"("sub") ON DELETE no action ON UPDATE no action`,
      );
    }
  });

  it("is append-only except for the four columns a decision has to write", () => {
    expect(MIGRATION).toContain(
      "CREATE RULE role_change_proposals_no_delete AS ON DELETE TO role_change_proposals DO INSTEAD NOTHING",
    );
    expect(MIGRATION).toContain("RAISE EXCEPTION 'role_change_proposals is append-only'");
    expect(MIGRATION).toContain("CREATE TRIGGER role_change_proposals_no_truncate BEFORE TRUNCATE");
    expect(MIGRATION).toContain(
      "RAISE EXCEPTION 'role_change_proposals allows a change to state, approver_sub, cancelled_by and decided_at only'",
    );
    expect(MIGRATION).toContain("CREATE TRIGGER role_change_proposals_decision_only BEFORE UPDATE");

    // A decision is final, the rule `policy_versions` holds about an approval: a second UPDATE
    // cannot reopen a decided row, so an approval cannot be replaced by a withdrawal or the other
    // way round.
    expect(MIGRATION).toContain("IF OLD.state IS DISTINCT FROM 'pending' THEN");
    expect(MIGRATION).toContain("RAISE EXCEPTION 'role_change_proposals decision is final'");

    // IS DISTINCT FROM, never `<>`: `approver_sub`, `cancelled_by` and `decided_at` are nullable
    // and `NULL <> NULL` is NULL, which would leave the guard silently passing. The three other
    // schema tests ban `<>` in a guard for the same reason.
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    // A `to_roles` an UPDATE could rewrite would be an approval of something nobody proposed, and
    // a `proposer_sub` an UPDATE could rewrite would be four eyes with a way around it.
    for (const column of [
      "id",
      "proposer_sub",
      "subject_sub",
      "from_roles",
      "to_roles",
      "created_at",
    ]) {
      expect(MIGRATION, `guards ${column}`).toContain(
        `NEW.${column} IS DISTINCT FROM OLD.${column}`,
      );
    }
    // The four columns an UPDATE may change are the four the guard does not name.
    for (const column of ["state", "approver_sub", "cancelled_by", "decided_at"]) {
      expect(MIGRATION, `permits ${column}`).not.toContain(`NEW.${column} IS DISTINCT FROM`);
    }
  });

  it("is additive: it creates its own table and alters nothing else", () => {
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "organizations",
      "policy_versions",
      "operator_invites",
      "workspaces",
      "memberships",
      "agent_versions",
      "conversations",
      "inbox_events",
      "tool_runs",
      "outbox",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
    const altered = [...STATEMENTS.matchAll(/ALTER TABLE "([a-z_]+)"/g)].map((match) => match[1]);
    expect(new Set(altered)).toEqual(new Set(["role_change_proposals"]));
    expect(STATEMENTS).not.toMatch(/\bDROP (TABLE|RULE|TRIGGER|FUNCTION|CONSTRAINT)\b/);
    expect([...STATEMENTS.matchAll(/CREATE TABLE "([a-z_]+)"/g)].map((match) => match[1])).toEqual([
      "role_change_proposals",
    ]);
    // `operator_accounts` is reached twice and in two ways only: as the target of the four foreign
    // keys, and as the function the guard trigger of 0003 points at. The trigger itself is kept.
    expect(STATEMENTS).not.toMatch(/\b(DROP|CREATE) TRIGGER "?operator_accounts/);
    expect(
      [...STATEMENTS.matchAll(/CREATE OR REPLACE FUNCTION ([a-z_]+)\(/g)].map((match) => match[1]),
    ).toEqual([
      "role_change_proposals_block_truncate",
      "role_change_proposals_guard_update",
      "operator_accounts_guard_update",
    ]);
  });

  it("is readable: no invisible or control characters in the file", () => {
    // Checked by code point rather than by a character class, because a class written here would
    // put the very characters it forbids into this file — the finding migration 0005 made.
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
