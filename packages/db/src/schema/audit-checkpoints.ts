import { sql } from "drizzle-orm";
import { unique, bigint, check, customType, pgTable, text, timestamp } from "drizzle-orm/pg-core";

import { workspaceColumn } from "./workspace-access";

/** `bytea` <-> `Uint8Array`, as in `audit-events.ts` (its copy is module-private there). */
const bytea = customType<{ data: Uint8Array; driverData: Buffer }>({
  dataType: () => "bytea",
  toDriver: (value) => Buffer.from(value),
  fromDriver: (value) => new Uint8Array(value),
});

/**
 * Signed checkpoints of the `audit_events` hash chain (see @mcpshield/audit). A hash chain without
 * a key can be recomputed by anyone who can write to the table, so a truncated tail, an emptied
 * table and a wholly rebuilt chain are indistinguishable from a genuine one. A checkpoint pins one
 * chain head `(sequence_number, hash)` under the operator's Ed25519 signature, kept here and in
 * files outside the database, which makes those three tamperings detectable.
 *
 * A separate table, not an `audit_events` row: an event would be hashed into the very chain it
 * anchors. No foreign key either — a checkpoint file must verify against a chain this database no
 * longer has. Append-only by the same rules and trigger as `audit_events` (migration 0002); a table
 * owner can disable them, so tampering is detected by `verifyAuditChain`, not prevented here.
 */
export const auditCheckpoints = pgTable(
  "audit_checkpoints",
  {
    workspaceId: workspaceColumn(),
    /** The `audit_events.sequence_number` this checkpoint pins. One checkpoint per head. */
    sequenceNumber: bigint("sequence_number", { mode: "bigint" }).notNull(),
    /** The chain hash at that sequence number: 32 bytes. */
    hash: bytea("hash").notNull(),
    /** Instant the writer signed, part of the signed material. */
    recordedAt: timestamp("recorded_at", { withTimezone: true, mode: "date" }).notNull(),
    /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
    signatureKeyId: text("signature_key_id").notNull(),
    /** The 64-byte Ed25519 signature over the canonical checkpoint root. */
    signatureValue: bytea("signature_value").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true, mode: "date" })
      .notNull()
      .default(sql`date_trunc('milliseconds', now())`),
  },
  (table) => [
    unique("audit_checkpoints_workspace_sequence")
      .on(table.workspaceId, table.sequenceNumber)
      .nullsNotDistinct(),
    check("audit_checkpoints_sequence_number_positive", sql`${table.sequenceNumber} >= 1`),
    check("audit_checkpoints_hash_length", sql`octet_length(${table.hash}) = 32`),
    check(
      "audit_checkpoints_signature_value_length",
      sql`octet_length(${table.signatureValue}) = 64`,
    ),
    check("audit_checkpoints_key_id_hex", sql`${table.signatureKeyId} ~ '^[0-9a-f]{32}$'`),
    // The signed material carries this instant in ISO 8601 with milliseconds; a finer column
    // value could hide an edit, exactly as for audit_events.
    check(
      "audit_checkpoints_recorded_at_ms",
      sql`${table.recordedAt} = date_trunc('milliseconds', ${table.recordedAt})`,
    ),
    check(
      "audit_checkpoints_created_at_ms",
      sql`${table.createdAt} = date_trunc('milliseconds', ${table.createdAt})`,
    ),
  ],
).enableRLS();

export type AuditCheckpointRow = typeof auditCheckpoints.$inferSelect;
export type NewAuditCheckpointRow = typeof auditCheckpoints.$inferInsert;
