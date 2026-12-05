import { sql } from "drizzle-orm";
import { check, pgTable, text, unique } from "drizzle-orm/pg-core";

import { ID_PATTERN, idShape, msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { workspaces } from "./workspaces";

/**
 * An agent as the workspace's operator sees it: a name, a lifecycle and a pointer at the version
 * that is currently live. The configuration itself is never here — it is in `agent_versions`,
 * which is append-only, so "what this agent was doing last Tuesday" stays answerable.
 *
 * `active_version_id` deliberately carries **no** `references()` in this schema. Its foreign key
 * is a cycle (`agents` → `agent_versions` → `agents`), and declaring it here would make the two
 * modules import each other; the extras callback below runs while the module is still being
 * evaluated, so the second table would be read before it exists. Migration 0005 adds that one
 * constraint by hand at the end, as a composite over `(workspace_id, active_version_id)` — which
 * also means the live version must belong to this same workspace. A composite foreign key with a
 * NULL column is not enforced (MATCH SIMPLE), and that is exactly right: a draft agent has no
 * live version yet.
 *
 * The unique pair `(workspace_id, id)` is not a second uniqueness claim — `id` is already the
 * primary key. It is the **target** every child's composite foreign key points at, which is how
 * the database, rather than a convention in the code, refuses a conversation in one workspace
 * that names an agent in another.
 */
export const agents = pgTable(
  "agents",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    name: text("name").notNull(),
    /** The live version, or NULL while the agent is a draft. Foreign key added in 0005. */
    activeVersionId: text("active_version_id"),
    status: text("status").notNull().default("draft"),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    unique("agents_workspace_id_key").on(table.workspaceId, table.id),
    // Two agents in one workspace may not share a name: the operator picks agents by name.
    unique("agents_workspace_name_key").on(table.workspaceId, table.name),
    idShape("agents_id_shape", table.id),
    safeText("agents_name_shape", table.name, 256),
    check("agents_status_known", oneOf(table.status, ["draft", "published", "paused"])),
    check(
      "agents_active_version_shape",
      sql`${table.activeVersionId} is null
        or ${table.activeVersionId} ~ ${sql.raw(`'${ID_PATTERN}'`)}`,
    ),
    msPrecision("agents_created_at_ms", table.createdAt),
  ],
);

export type AgentRow = typeof agents.$inferSelect;
export type NewAgentRow = typeof agents.$inferInsert;
