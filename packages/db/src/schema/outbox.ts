import { sql } from "drizzle-orm";
import { check, foreignKey, integer, pgTable, primaryKey, text, unique } from "drizzle-orm/pg-core";

import { idShape, msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { conversations } from "./conversations";
import { workspaces } from "./workspaces";

/**
 * What is still to be sent outward, exactly once. The unique pair `(workspace_id, idem_key)` is
 * the idempotency: a retry of the same logical send is a duplicate key, not a second message to
 * the contact. Per tenant, for the same reason as `inbox_events` — two workspaces may compute the
 * same key, and a global index would let one suppress the other's message.
 *
 * Mutable by nature, and the only one of these tables that is: a delivery is attempted, fails,
 * is attempted again, and ends `sent` or `dead`. So `state`, `attempts` and `updated_at` are
 * writable — and the trigger in migration 0005 raises on a change to anything else, because an
 * outbox row whose `idem_key` or `conversation_id` could be rewritten would be an idempotency
 * guarantee that an UPDATE can walk around. DELETE and TRUNCATE are refused: a row that was sent
 * is the evidence that it was sent.
 */
export const outbox = pgTable(
  "outbox",
  {
    id: text("id").notNull(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    conversationId: text("conversation_id").notNull(),
    /** The caller's key for this logical send; the idempotency key. */
    idemKey: text("idem_key").notNull(),
    state: text("state").notNull().default("pending"),
    /** Delivery attempts so far. `dead` is where a bounded retry policy gives up. */
    attempts: integer("attempts").notNull().default(0),
    createdAt: msTimestamp("created_at"),
    updatedAt: msTimestamp("updated_at"),
  },
  (table) => [
    primaryKey({ name: "outbox_workspace_id_pk", columns: [table.workspaceId, table.id] }),
    // Idempotency, per tenant.
    unique("outbox_workspace_idem_key").on(table.workspaceId, table.idemKey),
    // Composite: a message cannot be queued against a conversation in another workspace.
    foreignKey({
      name: "outbox_conversation_fk",
      columns: [table.workspaceId, table.conversationId],
      foreignColumns: [conversations.workspaceId, conversations.id],
    }),
    idShape("outbox_id_shape", table.id),
    idShape("outbox_conversation_id_shape", table.conversationId),
    safeText("outbox_idem_key_shape", table.idemKey, 256),
    check("outbox_state_known", oneOf(table.state, ["pending", "sent", "failed", "dead"])),
    check("outbox_attempts_non_negative", sql`${table.attempts} >= 0`),
    msPrecision("outbox_created_at_ms", table.createdAt),
    msPrecision("outbox_updated_at_ms", table.updatedAt),
  ],
).enableRLS();

export type OutboxRow = typeof outbox.$inferSelect;
export type NewOutboxRow = typeof outbox.$inferInsert;
