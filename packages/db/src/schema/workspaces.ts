import { sql } from "drizzle-orm";
import { check, pgTable, text } from "drizzle-orm/pg-core";

import { msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";

/**
 * The tenant every agent table hangs from. Not `organizations`: that table was step 0's proof that
 * the migration pipeline works end to end, it has no consumer anywhere in the repository, and
 * renaming it would mean editing migration 0000 — which this step must not do.
 *
 * `id` is a slug, not a UUID, and it is the primary key: every child row carries it, it appears in
 * the operator's own URLs, and a readable tenant key is what makes a cross-tenant mistake visible
 * in a query result rather than hidden behind two indistinguishable UUIDs. The CHECK is the same
 * shape `canonicalizeSlug` produces (`../slug.ts`, `SLUG_PATTERN`), so the database refuses an id
 * the application would never have made.
 */
export const workspaces = pgTable(
  "workspaces",
  {
    /** Canonical slug, as `canonicalizeSlug` yields: lowercase alphanumerics, single hyphens. */
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    /** `suspended` keeps the rows and stops the work; nothing is deleted to switch a tenant off. */
    status: text("status").notNull().default("active"),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    // `SLUG_PATTERN` and `SLUG_MAX_LENGTH` from ../slug.ts, restated in SQL: the database must
    // refuse an id the application's own canonicalizer would have rejected.
    check(
      "workspaces_id_slug",
      sql`${table.id} ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length(${table.id}) <= 63`,
    ),
    safeText("workspaces_name_shape", table.name, 256),
    check("workspaces_status_known", oneOf(table.status, ["active", "suspended"])),
    msPrecision("workspaces_created_at_ms", table.createdAt),
  ],
).enableRLS();

export type WorkspaceRow = typeof workspaces.$inferSelect;
export type NewWorkspaceRow = typeof workspaces.$inferInsert;
