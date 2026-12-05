import { check, foreignKey, pgTable, primaryKey, text, unique } from "drizzle-orm/pg-core";

import { idShape, msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { conversations } from "./conversations";
import { workspaces } from "./workspaces";

/**
 * Every inbound event, exactly once. The unique pair `(workspace_id, provider_event_id)` is the
 * deduplication: a provider that retries its webhook — and every provider does — gets a duplicate
 * key instead of a second conversation turn, and the guarantee is the database's rather than a
 * check the receiving code might forget under load.
 *
 * Scoped to the workspace on purpose: two tenants may legitimately receive the same provider event
 * id, and a global unique index would let one tenant's traffic suppress another's.
 *
 * Append-only in the directions that matter (migration 0005): DELETE is swallowed and TRUNCATE
 * raises, so the record that an event arrived cannot be removed. UPDATE is **not** swallowed,
 * because processing has to be able to report its outcome; a trigger allows a change to `state`
 * alone, by the same shape as `operator_accounts` in 0003.
 */
export const inboxEvents = pgTable(
  "inbox_events",
  {
    id: text("id").notNull(),
    workspaceId: text("workspace_id")
      .notNull()
      .references(() => workspaces.id),
    conversationId: text("conversation_id").notNull(),
    /** The provider's own id for this delivery; the deduplication key. */
    providerEventId: text("provider_event_id").notNull(),
    state: text("state").notNull().default("received"),
    receivedAt: msTimestamp("received_at"),
  },
  (table) => [
    primaryKey({ name: "inbox_events_workspace_id_pk", columns: [table.workspaceId, table.id] }),
    // Deduplication, per tenant.
    unique("inbox_events_workspace_provider_key").on(table.workspaceId, table.providerEventId),
    // Composite: an event cannot be filed against a conversation in another workspace.
    foreignKey({
      name: "inbox_events_conversation_fk",
      columns: [table.workspaceId, table.conversationId],
      foreignColumns: [conversations.workspaceId, conversations.id],
    }),
    idShape("inbox_events_id_shape", table.id),
    idShape("inbox_events_conversation_id_shape", table.conversationId),
    safeText("inbox_events_provider_event_id_shape", table.providerEventId, 256),
    check("inbox_events_state_known", oneOf(table.state, ["received", "processed", "failed"])),
    msPrecision("inbox_events_received_at_ms", table.receivedAt),
  ],
).enableRLS();

export type InboxEventRow = typeof inboxEvents.$inferSelect;
export type NewInboxEventRow = typeof inboxEvents.$inferInsert;
