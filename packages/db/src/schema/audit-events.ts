import { sql } from "drizzle-orm";
import {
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
    sequenceNumber: bigint("sequence_number", { mode: "bigint" }).primaryKey(),
    requestId: text("request_id").notNull(),
    eventType: text("event_type").notNull(),
    toolName: text("tool_name").notNull(),
    occurredAt: timestamp("occurred_at", { withTimezone: true, mode: "date" }).notNull(),
    recordedAt: timestamp("recorded_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
    payload: jsonb("payload").notNull(),
    prevHash: bytea("prev_hash").notNull(),
    hash: bytea("hash").notNull(),
  },
  (table) => [
    index("audit_events_request_id_idx").on(table.requestId),
    index("audit_events_occurred_at_idx").on(table.occurredAt.desc()),
    index("audit_events_event_type_idx").on(table.eventType),
    check("audit_events_sequence_number_positive", sql`${table.sequenceNumber} >= 1`),
    check(
      "audit_events_event_type_known",
      sql`${table.eventType} IN ('authorize', 'upstream_ok', 'upstream_error', 'deny_response')`,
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
);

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
