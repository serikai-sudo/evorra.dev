import { sql } from "drizzle-orm";
import {
  unique,
  bigint,
  check,
  customType,
  index,
  jsonb,
  pgTable,
  smallint,
  text,
  timestamp,
} from "drizzle-orm/pg-core";

import { workspaceColumn } from "./workspace-access";

/** `bytea` <-> `Uint8Array` (node-postgres returns a Buffer, which is a Uint8Array). */
const bytea = customType<{ data: Uint8Array; driverData: Buffer }>({
  dataType: () => "bytea",
  toDriver: (value) => Buffer.from(value),
  fromDriver: (value) => new Uint8Array(value),
});

/**
 * Append-only audit trail with an application-side SHA-256 hash chain (see @mcpshield/audit).
 * `sequence_number` is assigned by the writer (previous + 1, starting at 1) while it holds the
 * `audit_chain_lock` lock, so a gap always means tampering; a bigserial would leave gaps on
 * rollback. `recorded_at` is taken by the writer under that lock and is part of the hashed
 * payload. UPDATE/DELETE are swallowed by rules and TRUNCATE raises (migration 0001). The
 * database is not trusted: the chain is computed and verified in the application only.
 */
export const auditEvents = pgTable(
  "audit_events",
  {
    workspaceId: workspaceColumn(),
    sequenceNumber: bigint("sequence_number", { mode: "bigint" }).notNull(),
    requestId: text("request_id").notNull(),
    eventType: text("event_type").notNull(),
    /**
     * The tool a call named, or NULL for an operator action: an operator changes policy, they do
     * not invoke a tool. Nullable since migration 0004 (step 20a).
     */
    toolName: text("tool_name"),
    occurredAt: timestamp("occurred_at", { withTimezone: true, mode: "date" }).notNull(),
    recordedAt: timestamp("recorded_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
    payload: jsonb("payload").notNull(),
    prevHash: bytea("prev_hash").notNull(),
    hash: bytea("hash").notNull(),
  },
  (table) => [
    unique("audit_events_workspace_sequence")
      .on(table.workspaceId, table.sequenceNumber)
      .nullsNotDistinct(),
    index("audit_events_request_id_idx").on(table.workspaceId, table.requestId),
    index("audit_events_occurred_at_idx").on(table.workspaceId, table.occurredAt.desc()),
    index("audit_events_event_type_idx").on(table.workspaceId, table.eventType),
    check("audit_events_sequence_number_positive", sql`${table.sequenceNumber} >= 1`),
    check(
      "audit_events_event_type_known",
      sql`${table.eventType} IN (
        'authorize', 'upstream_ok', 'upstream_error', 'deny_response',
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated',
        'tenant_provisioned'
      )`,
    ),
    // NULL exactly for the operator kinds — the login, the three policy actions, the four
    // account actions of migration 0007 and the provisioning of migration 0015. Without this, an agent row could be written with no tool
    // name and only `verifyAuditChain` would notice; the column and the payload are meant to
    // agree, and the database can say so itself.
    check(
      "audit_events_tool_name_presence",
      sql`(${table.eventType} IN (
        'operator_login', 'policy_proposed', 'policy_approved', 'policy_deployed',
        'operator_invited', 'operator_activated', 'role_changed', 'operator_deactivated',
        'tenant_provisioned'
      ))
        = (${table.toolName} IS NULL)`,
    ),
    check("audit_events_prev_hash_length", sql`octet_length(${table.prevHash}) = 32`),
    check("audit_events_hash_length", sql`octet_length(${table.hash}) = 32`),
    // Payload timestamps are ISO 8601 with milliseconds; finer column values could hide edits.
    check(
      "audit_events_occurred_at_ms",
      sql`${table.occurredAt} = date_trunc('milliseconds', ${table.occurredAt})`,
    ),
    check(
      "audit_events_recorded_at_ms",
      sql`${table.recordedAt} = date_trunc('milliseconds', ${table.recordedAt})`,
    ),
  ],
).enableRLS();

/**
 * Always empty. Writers take `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE` as the first
 * statement of their SERIALIZABLE transaction: LOCK takes no snapshot, so the chain head they
 * read afterwards is current. Locking this table instead of `audit_events` keeps the writer's
 * privileges on `audit_events` at SELECT + INSERT (LOCK in EXCLUSIVE mode needs UPDATE on the
 * locked table).
 */
export const auditChainLock = pgTable(
  "audit_chain_lock",
  { id: smallint("id").primaryKey() },
  (table) => [check("audit_chain_lock_never_used", sql`${table.id} = 1`)],
);

export type AuditEventRow = typeof auditEvents.$inferSelect;
export type NewAuditEventRow = typeof auditEvents.$inferInsert;
