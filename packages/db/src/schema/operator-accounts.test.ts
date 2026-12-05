import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { getTableConfig } from "drizzle-orm/pg-core";
import { describe, expect, it } from "vitest";

import { operatorAccounts } from "./operator-accounts";

/**
 * What a unit test can hold about migration 0006: the two columns the hosted demo needs are there
 * with the defaults every existing operator row must take, the CHECKs tie the hash column to the
 * provider and the second factor to the seed, and the hand-written UPDATE guard — which
 * drizzle-kit does not represent — is the NULL-safe one that also knows the new columns.
 *
 * The real verification is live SQL against PostgreSQL (each CHECK and the trigger in both
 * directions); these assertions exist so a dropped guard fails in the gate, not on a deployment.
 */

const MIGRATION = readFileSync(
  fileURLToPath(new URL("../../migrations/0006_auth_providers.sql", import.meta.url)),
  "utf8",
);

/** The migration with its `--` comments removed: claims about statements, not about prose. */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

/** Migration 0009, which replaces that guard for the third time. The live one. */
const GUARD_NOW = readFileSync(
  fileURLToPath(new URL("../../migrations/0009_role_change_proposals.sql", import.meta.url)),
  "utf8",
).replaceAll(/^\s*--.*$/gm, "");

describe("operator_accounts after migration 0006", () => {
  it("names the provider, requires the factor by default, and lets the seed be NULL", () => {
    const columns = new Map(getTableConfig(operatorAccounts).columns.map((c) => [c.name, c]));
    expect(columns.get("provider")?.notNull).toBe(true);
    expect(columns.get("provider")?.hasDefault).toBe(true);
    expect(columns.get("mfa_required")?.notNull).toBe(true);
    expect(columns.get("mfa_required")?.hasDefault).toBe(true);
    expect(columns.get("totp_secret")?.notNull).toBe(false);
    // The identity and the credentials are as they were.
    for (const name of ["sub", "email", "password_hash", "roles", "active", "created_at"]) {
      expect(columns.get(name)?.notNull, name).toBe(true);
    }
  });
});

describe("migration 0006", () => {
  it("adds the columns with the backfill every existing operator needs", () => {
    // Every row before this migration is a password operator with a seed: `password`, `true`.
    expect(STATEMENTS).toContain(`ADD COLUMN "provider" text DEFAULT 'password' NOT NULL`);
    expect(STATEMENTS).toContain(`ADD COLUMN "mfa_required" boolean DEFAULT true NOT NULL`);
    expect(STATEMENTS).toContain(`ALTER COLUMN "totp_secret" DROP NOT NULL`);
  });

  it("ties the hash column to the provider and the factor to the seed", () => {
    expect(STATEMENTS).toContain(`"operator_accounts"."provider" in ('password', 'google')`);
    expect(STATEMENTS).toContain(
      `"operator_accounts"."provider" = 'password' and "operator_accounts"."password_hash" ~ '^scrypt\\$'`,
    );
    expect(STATEMENTS).toContain(
      `"operator_accounts"."provider" = 'google' and "operator_accounts"."password_hash" = 'oauth:google'`,
    );
    expect(STATEMENTS).toContain(
      `"operator_accounts"."totp_secret" is null or octet_length("operator_accounts"."totp_secret") between 45 and 1024`,
    );
    expect(STATEMENTS).toContain(
      `"operator_accounts"."mfa_required" = ("operator_accounts"."totp_secret" is not null)`,
    );
  });

  it("replaces the update guard with one that survives NULL and knows the new columns", () => {
    expect(STATEMENTS).toContain("CREATE OR REPLACE FUNCTION operator_accounts_guard_update()");
    // `<>` is NULL when either side is NULL, and the guard would pass silently.
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of [
      "sub",
      "email",
      "password_hash",
      "totp_secret",
      "roles",
      "provider",
      "mfa_required",
      "created_at",
    ]) {
      expect(MIGRATION, column).toContain(`NEW.${column} IS DISTINCT FROM OLD.${column}`);
    }
    // The one column an UPDATE may change is the one the guard does not name. This is a claim
    // about the 0006 file, which is history and does not change; migration 0009 replaces the
    // function and lets `roles` through as well, which the next block holds.
    expect(MIGRATION).not.toContain("NEW.active");
    expect(STATEMENTS).toContain("operator_accounts allows a change to active only");
    // The trigger of 0003 is kept, not recreated: nothing here drops or creates a trigger.
    expect(STATEMENTS).not.toMatch(/\b(DROP|CREATE) TRIGGER\b/);
  });

  it("touches operator_accounts and nothing else, and drops no table or guard", () => {
    const altered = [...STATEMENTS.matchAll(/ALTER TABLE "([a-z_]+)"/g)]
      .map((match) => match[1])
      .filter((name): name is string => name !== undefined);
    expect(altered.length).toBeGreaterThan(0);
    expect(new Set(altered)).toEqual(new Set(["operator_accounts"]));
    expect(STATEMENTS).not.toMatch(/\bDROP (TABLE|RULE|TRIGGER|FUNCTION)\b/);
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "policy_versions",
      "organizations",
      "workspaces",
      "agents",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
  });

  it("is reviewable: no invisible or control characters anywhere in it", () => {
    // Checked by code point, not by a character class, for the reason agent-tables.test.ts gives:
    // a class written here would put the forbidden characters into this file.
    const offending: string[] = [];
    for (let index = 0; index < MIGRATION.length; index += 1) {
      const code = MIGRATION.charCodeAt(index);
      const invisible =
        (code >= 0x20_0b && code <= 0x20_0f) ||
        (code >= 0x20_2a && code <= 0x20_2e) ||
        (code >= 0x20_66 && code <= 0x20_69) ||
        code === 0xfe_ff;
      const control = code === 0x7f || (code < 0x20 && code !== 0x09 && code !== 0x0a);
      if (invisible || control) {
        offending.push(code.toString(16));
      }
    }
    expect(offending).toEqual([]);
  });
});

describe("the operator_accounts update guard after migration 0009", () => {
  it("lets `roles` through, and nothing else joins it", () => {
    // 0009 is the migration that gives the console a way to change somebody's roles at all: until
    // then the guard raised on any UPDATE naming the column, so apart from the admin seeded by
    // whoever installed the deployment there was no admin and no way to make one. What that costs
    // is stated in the migration and in CLAUDE.md: four eyes on a role change now rests on
    // `role_change_proposals_four_eyes` plus the one writer, not on this guard alone.
    expect(GUARD_NOW).toContain("CREATE OR REPLACE FUNCTION operator_accounts_guard_update()");
    expect(GUARD_NOW).toContain("operator_accounts allows a change to active and roles only");
    expect(GUARD_NOW).not.toContain("NEW.roles");
    expect(GUARD_NOW).not.toContain("NEW.active");
    // The other seven still raise, and still through a NULL-safe comparison: `totp_secret` is
    // nullable and `NULL <> NULL` is NULL, which would leave the guard silently passing.
    expect(GUARD_NOW).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of [
      "sub",
      "email",
      "password_hash",
      "totp_secret",
      "provider",
      "mfa_required",
      "created_at",
    ]) {
      expect(GUARD_NOW, column).toContain(`NEW.${column} IS DISTINCT FROM OLD.${column}`);
    }
  });

  it("keeps the trigger of 0003 bound, and replaces only the function it points at", () => {
    // Widening what a guard permits cannot break a narrower UPDATE, so `deactivateMember`'s
    // `SET active = false` is untouched — but a dropped and recreated trigger could lose its
    // timing or its table, so nothing here creates or drops one on this table.
    expect(GUARD_NOW).not.toMatch(/\b(DROP|CREATE) TRIGGER "?operator_accounts/);
    expect(GUARD_NOW).not.toMatch(/\bALTER TABLE "operator_accounts"/);
  });
});
