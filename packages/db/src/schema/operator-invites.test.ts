import { getTableConfig } from "drizzle-orm/pg-core";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { operatorInvites } from "./operator-invites";

/**
 * The invitation register, migration 0008.
 *
 * The real verification is live SQL against PostgreSQL, where every CHECK, the partial index, the
 * rules and the guard trigger are exercised in both directions. These tests exist so that a
 * rename or a dropped guard fails in the gate rather than on a deployment.
 */

const MIGRATION = readFileSync(
  fileURLToPath(new URL("../../migrations/0008_operator_invites.sql", import.meta.url)),
  "utf8",
);

/** The migration with its `--` comments removed: claims about statements, not about prose. */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

describe("operator_invites", () => {
  it("is one table with the columns the writers name", () => {
    const config = getTableConfig(operatorInvites);
    expect(config.name).toBe("operator_invites");
    const columns = new Map(config.columns.map((column) => [column.name, column]));
    expect([...columns.keys()].sort()).toEqual([
      "claimed_at",
      "created_at",
      "expires_at",
      "id",
      "invited_by",
      "roles",
      "state",
      "sub",
      "token_hash",
      "workspace_id",
    ]);
    for (const column of config.columns) {
      expect(column.name, column.name).toMatch(/^[a-z][a-z0-9_]*$/);
    }
    // Claimed is the one nullable column: everything else identifies the invitation.
    expect(columns.get("claimed_at")?.notNull).toBe(false);
    for (const name of ["id", "sub", "roles", "token_hash", "invited_by", "state", "created_at"]) {
      expect(columns.get(name)?.notNull, name).toBe(true);
    }
    // The writer sets the expiry from its own clock, so the column must not have a default.
    expect(columns.get("expires_at")?.notNull).toBe(true);
    expect(columns.get("expires_at")?.hasDefault).toBe(false);
    expect(columns.get("created_at")?.hasDefault).toBe(true);
    expect(columns.get("state")?.hasDefault).toBe(true);
  });

  it("states every date to the millisecond", () => {
    const config = getTableConfig(operatorInvites);
    const dates = config.columns.filter((column) => column.columnType === "PgTimestamp");
    expect(dates.map((column) => column.name).sort()).toEqual([
      "claimed_at",
      "created_at",
      "expires_at",
    ]);
    for (const column of dates) {
      // A finer value could hide an edit that an ISO 8601 rendering would not show.
      expect(MIGRATION, column.name).toContain(
        `"${config.name}"."${column.name}" = date_trunc('milliseconds', "${config.name}"."${column.name}")`,
      );
    }
  });

  it("refuses `admin` in the database, not only in the action", () => {
    // An invitation is claimed by somebody nobody is watching. A bug in an action, a hand-written
    // INSERT or a later caller must not be able to hand out full rights through it.
    expect(MIGRATION).toContain(`"operator_invites"."roles" <@ '["reviewer", "operator"]'::jsonb`);
    expect(MIGRATION).toContain(`jsonb_array_length("operator_invites"."roles") between 1 and 2`);
    expect(MIGRATION).not.toContain('"admin"');
  });

  it("states the remaining constraints once each", () => {
    const expected: readonly [string, string][] = [
      ["operator_invites_id_shape", `"operator_invites"."id" ~ '^inv_[A-Za-z0-9_-]{22}$'`],
      ["operator_invites_token_hash_length", `octet_length("operator_invites"."token_hash") = 32`],
      [
        "operator_invites_state_known",
        `"operator_invites"."state" in ('pending', 'claimed', 'revoked')`,
      ],
      [
        "operator_invites_expires_after_created",
        `"operator_invites"."expires_at" > "operator_invites"."created_at"`,
      ],
      [
        "operator_invites_claimed_at_matches_state",
        `("operator_invites"."state" = 'claimed') = ("operator_invites"."claimed_at" is not null)`,
      ],
    ];
    for (const [name, predicate] of expected) {
      expect(MIGRATION, name).toContain(`CONSTRAINT "${name}" CHECK (${predicate})`);
    }
    // One identity, one spelling: the rule `operator_accounts` and `memberships` also hold.
    expect(MIGRATION).toContain(`"operator_invites"."sub" = lower("operator_invites"."sub")`);
    expect(MIGRATION).toContain(
      `"operator_invites"."sub" = normalize("operator_invites"."sub", NFC)`,
    );
  });

  it("holds one claimable invitation per address, and names its author", () => {
    // Partial, because a claimed or revoked row must stay in the table and must not block a later
    // invitation — so this cannot be a plain unique constraint.
    expect(MIGRATION).toContain(
      `CREATE UNIQUE INDEX "operator_invites_pending_sub_key" ON "operator_invites" USING btree ("sub") WHERE "operator_invites"."state" = 'pending'`,
    );
    expect(MIGRATION).toContain(
      `CREATE UNIQUE INDEX "operator_invites_token_hash_key" ON "operator_invites" USING btree ("token_hash")`,
    );
    // No cascade: an invitation keeps naming its author after that author is deactivated.
    expect(MIGRATION).toContain(
      `FOREIGN KEY ("invited_by") REFERENCES "public"."operator_accounts"("sub") ON DELETE no action ON UPDATE no action`,
    );
  });

  it("is append-only except for the two columns claiming has to write", () => {
    expect(MIGRATION).toContain(
      "CREATE RULE operator_invites_no_delete AS ON DELETE TO operator_invites DO INSTEAD NOTHING",
    );
    expect(MIGRATION).toContain("RAISE EXCEPTION 'operator_invites is append-only'");
    expect(MIGRATION).toContain("CREATE TRIGGER operator_invites_no_truncate BEFORE TRUNCATE");
    expect(MIGRATION).toContain(
      "RAISE EXCEPTION 'operator_invites allows a change to state and claimed_at only'",
    );
    expect(MIGRATION).toContain("CREATE TRIGGER operator_invites_state_only BEFORE UPDATE");

    // IS DISTINCT FROM, never `<>`: `claimed_at` is nullable and `NULL <> NULL` is NULL, which
    // would leave the guard silently passing. Both other schema tests ban `<>` for this reason.
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of [
      "id",
      "sub",
      "roles",
      "token_hash",
      "invited_by",
      "created_at",
      "expires_at",
    ]) {
      expect(MIGRATION, `guards ${column}`).toContain(
        `NEW.${column} IS DISTINCT FROM OLD.${column}`,
      );
    }
    // The two columns an UPDATE may change are the two the guard does not name.
    expect(MIGRATION).not.toContain("NEW.state");
    expect(MIGRATION).not.toContain("NEW.claimed_at");
  });

  it("is additive: it creates its own table and alters nothing else", () => {
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "organizations",
      "policy_versions",
      "agent_versions",
      "tool_runs",
      "memberships",
      "workspaces",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
    // `operator_accounts` appears once and only as the target of the foreign key.
    const altered = [...STATEMENTS.matchAll(/ALTER TABLE "([a-z_]+)"/g)].map((match) => match[1]);
    expect(new Set(altered)).toEqual(new Set(["operator_invites"]));
    expect(STATEMENTS).not.toMatch(/\bDROP (TABLE|RULE|TRIGGER|FUNCTION|CONSTRAINT)\b/);
    expect([...STATEMENTS.matchAll(/CREATE TABLE "([a-z_]+)"/g)].map((match) => match[1])).toEqual([
      "operator_invites",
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
