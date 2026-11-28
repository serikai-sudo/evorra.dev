import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { getTableConfig } from "drizzle-orm/pg-core";
import { describe, expect, it } from "vitest";

import { agents } from "./agents";
import { agentVersions } from "./agent-versions";
import { conversations } from "./conversations";
import { inboxEvents } from "./inbox-events";
import { memberships } from "./memberships";
import { outbox } from "./outbox";
import { toolRuns } from "./tool-runs";
import { workspaces } from "./workspaces";

/**
 * What a unit test can hold about a schema: the tenant column is on every table that needs one,
 * the names are the ones the rest of the system will type, and the migration that ships carries
 * the hand-written objects drizzle-kit does not represent in its snapshot — the append-only
 * guards, the composite foreign keys and the one constraint that closes a cycle.
 *
 * The real verification is live SQL (each CHECK, each rule and each trigger exercised in both
 * directions against a real PostgreSQL); these tests exist so that a rename or a dropped guard
 * fails in the gate rather than on a deployment.
 */

const MIGRATION = readFileSync(
  fileURLToPath(new URL("../../migrations/0005_agent_tables.sql", import.meta.url)),
  "utf8",
);

/**
 * The migration with its `--` comments removed. The comments name the migrations this one copies
 * its constructions from, and "does not touch `audit_events`" is a claim about statements, not
 * about prose — asserted against the whole file it would forbid explaining where a guard came
 * from, which is the opposite of what these migrations are for.
 */
const STATEMENTS = MIGRATION.replaceAll(/^\s*--.*$/gm, "");

const AGENT_TABLES = [
  workspaces,
  memberships,
  agents,
  agentVersions,
  conversations,
  inboxEvents,
  toolRuns,
  outbox,
] as const;

describe("the agent tables", () => {
  it("are the eight this step adds, named as the migration names them", () => {
    expect(AGENT_TABLES.map((table) => getTableConfig(table).name)).toEqual([
      "workspaces",
      "memberships",
      "agents",
      "agent_versions",
      "conversations",
      "inbox_events",
      "tool_runs",
      "outbox",
    ]);
  });

  it("carry the tenant column everywhere but on the tenant itself", () => {
    // The foundation of domain 19: a row that cannot name its workspace cannot be isolated.
    for (const table of AGENT_TABLES) {
      const config = getTableConfig(table);
      const columns = config.columns.map((column) => column.name);
      expect(columns.includes("workspace_id"), config.name).toBe(config.name !== "workspaces");
    }
  });

  it("name every column in snake_case, as the rest of this schema does", () => {
    for (const table of AGENT_TABLES) {
      const config = getTableConfig(table);
      for (const column of config.columns) {
        expect(column.name, `${config.name}.${column.name}`).toMatch(/^[a-z][a-z0-9_]*$/);
      }
    }
  });

  it("store every instant to the millisecond", () => {
    // A finer value could hide an edit that an ISO 8601 rendering would not show — the rule
    // `audit_events` established and the reason its CHECK exists.
    for (const table of AGENT_TABLES) {
      const config = getTableConfig(table);
      for (const column of config.columns) {
        if (column.columnType === "PgTimestamp") {
          expect(MIGRATION, `${config.name}.${column.name}`).toContain(
            `"${config.name}"."${column.name}" = date_trunc('milliseconds', "${config.name}"."${column.name}")`,
          );
        }
      }
    }
  });
});

describe("the migration that ships", () => {
  it("is reviewable: no invisible or control characters anywhere in it", () => {
    // Written naively, the zero-width class resolves in TypeScript and the file ends up holding
    // real zero-width characters inside a bracket expression: correct SQL that nobody can read,
    // in a file whose whole purpose is being read.
    //
    // Checked by code point rather than by a character class, because a class written here would
    // put the very characters it forbids into this file — and a reviewer could not see them.
    // `charCodeAt` over UTF-16 units is exact here: every character in question is in the BMP,
    // so no surrogate pair can be split across the comparison.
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
    expect(MIGRATION).toContain("'[\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069\\ufeff]'");
  });

  it("closes every child reference against the tenant, not only against the parent", () => {
    // Two separate keys would accept a conversation in one workspace naming an agent in another.
    for (const [constraint, columns, target] of [
      ["agent_versions_agent_fk", '"workspace_id","agent_id"', '"agents"("workspace_id","id")'],
      ["conversations_agent_fk", '"workspace_id","agent_id"', '"agents"("workspace_id","id")'],
      [
        "inbox_events_conversation_fk",
        '"workspace_id","conversation_id"',
        '"conversations"("workspace_id","id")',
      ],
      [
        "tool_runs_conversation_fk",
        '"workspace_id","conversation_id"',
        '"conversations"("workspace_id","id")',
      ],
      [
        "outbox_conversation_fk",
        '"workspace_id","conversation_id"',
        '"conversations"("workspace_id","id")',
      ],
      [
        "agents_active_version_fk",
        '"workspace_id","active_version_id"',
        '"agent_versions"("workspace_id","id")',
      ],
    ] as const) {
      expect(MIGRATION, constraint).toContain(constraint);
      expect(MIGRATION, `${constraint} columns`).toContain(`FOREIGN KEY (${columns})`);
      expect(MIGRATION, `${constraint} target`).toContain(target);
    }
  });

  it("carries the deduplication and the idempotency as unique constraints", () => {
    expect(MIGRATION).toContain(
      'CONSTRAINT "inbox_events_workspace_provider_key" UNIQUE("workspace_id","provider_event_id")',
    );
    expect(MIGRATION).toContain(
      'CONSTRAINT "outbox_workspace_idem_key" UNIQUE("workspace_id","idem_key")',
    );
    expect(MIGRATION).toContain(
      'CONSTRAINT "agents_workspace_name_key" UNIQUE("workspace_id","name")',
    );
  });

  it("carries the append-only guards drizzle-kit does not represent", () => {
    // Fully append-only: a published configuration and a recorded decision are history.
    for (const table of ["agent_versions", "tool_runs"]) {
      expect(MIGRATION, table).toContain(
        `CREATE RULE ${table}_no_update AS ON UPDATE TO ${table} DO INSTEAD NOTHING`,
      );
    }
    // Every one of the four refuses DELETE and TRUNCATE.
    for (const table of ["agent_versions", "tool_runs", "inbox_events", "outbox"]) {
      expect(MIGRATION, table).toContain(
        `CREATE RULE ${table}_no_delete AS ON DELETE TO ${table} DO INSTEAD NOTHING`,
      );
      expect(MIGRATION, table).toContain(`RAISE EXCEPTION '${table} is append-only'`);
      expect(MIGRATION, table).toContain(`CREATE TRIGGER ${table}_no_truncate BEFORE TRUNCATE`);
    }
    // The two that must stay writable name exactly which columns may move, and compare with
    // IS DISTINCT FROM: `<>` yields NULL on a nullable column and the guard would pass silently.
    expect(MIGRATION).toContain("inbox_events allows a change to state only");
    expect(MIGRATION).toContain("outbox identity columns are immutable");
    expect(MIGRATION).not.toMatch(/NEW\.[a-z_]+ <> OLD\./);
    for (const column of ["id", "workspace_id", "conversation_id", "idem_key", "created_at"]) {
      expect(MIGRATION, `outbox guards ${column}`).toContain(
        `NEW.${column} IS DISTINCT FROM OLD.${column}`,
      );
    }
  });

  it("states each closed value set exactly once, in the migration's own words", () => {
    for (const [table, column, values] of [
      ["workspaces", "status", "'active', 'suspended'"],
      ["memberships", "role", "'owner', 'admin', 'editor', 'operator', 'viewer'"],
      ["agents", "status", "'draft', 'published', 'paused'"],
      ["conversations", "state", "'active', 'handoff', 'closed'"],
      ["inbox_events", "state", "'received', 'processed', 'failed'"],
      ["tool_runs", "decision", "'allow', 'deny'"],
      ["tool_runs", "outcome", "'ok', 'denied', 'upstream_error', 'resolver_error'"],
      ["outbox", "state", "'pending', 'sent', 'failed', 'dead'"],
    ] as const) {
      expect(MIGRATION, `${table}.${column}`).toContain(`"${table}"."${column}" in (${values})`);
    }
  });

  it("leaves the migrations before it alone", () => {
    // This step is additive: the audit chain's event types are not extended, because an agent's
    // tool calls are already in that chain under the event types the factory's sink writes.
    for (const table of [
      "audit_events",
      "audit_checkpoints",
      "operator_accounts",
      "organizations",
    ]) {
      expect(STATEMENTS, table).not.toContain(table);
    }
    expect(STATEMENTS).not.toMatch(/\bDROP\b/);
    // It does reference `policy_versions`, by pointing at it — never by changing it.
    expect(STATEMENTS).toContain('REFERENCES "public"."policy_versions"("version_number")');
    expect(STATEMENTS).not.toMatch(/ALTER TABLE "policy_versions"/);
  });
});
