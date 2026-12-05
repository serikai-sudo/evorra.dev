import { check, foreignKey, pgTable, primaryKey, text } from "drizzle-orm/pg-core";

import { agents } from "./agents";
import { idShape, msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { workspaces } from "./workspaces";

/**
 * One thread with one contact. Mutable by nature — a conversation moves from `active` to
 * `handoff` when a person takes over and to `closed` when it ends — so no append-only guard here;
 * what must not be rewritten is the *events* (`inbox_events`) and the *decisions* (`tool_runs`),
 * and those carry their own.
 *
 * `contact_ref` is a pseudonym the connector assigns, never a phone number or an address: this
 * table is queried by operators on a screen, and the identifier of a bank's customer has no
 * business being the join key of an operational journal. Mapping a pseudonym back to a person is
 * the connector's job, under its own access control.
 */
export const conversations = pgTable(
  "conversations",
  {
    id: text("id").notNull(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    agentId: text("agent_id").notNull(),
    /** A pseudonym for the contact. Not a phone number, not an address. */
    contactRef: text("contact_ref").notNull(),
    state: text("state").notNull().default("active"),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    // The target of every child's composite foreign key (`inbox_events`, `tool_runs`, `outbox`).
    primaryKey({ name: "conversations_workspace_id_pk", columns: [table.workspaceId, table.id] }),
    // Composite: a conversation cannot be handled by an agent in another workspace.
    foreignKey({
      name: "conversations_agent_fk",
      columns: [table.workspaceId, table.agentId],
      foreignColumns: [agents.workspaceId, agents.id],
    }),
    idShape("conversations_id_shape", table.id),
    idShape("conversations_agent_id_shape", table.agentId),
    safeText("conversations_contact_ref_shape", table.contactRef, 256),
    check("conversations_state_known", oneOf(table.state, ["active", "handoff", "closed"])),
    msPrecision("conversations_created_at_ms", table.createdAt),
  ],
).enableRLS();

export type ConversationRow = typeof conversations.$inferSelect;
export type NewConversationRow = typeof conversations.$inferInsert;
