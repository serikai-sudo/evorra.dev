import type { Database } from "@mcpshield/db";

/**
 * Public contract of the audit log. `AuditEvent` and `AuditSink` mirror the port declared by
 * @mcpshield/server-factory (the consumer owns the port); `types.test.ts` proves both shapes are
 * identical, so a drift fails `tsc`. The audit package has no runtime dependency on the factory.
 */

// --- Events (mirror of the server-factory port) -------------------------------------------

export type AuthorizeDenyCode = "unknown_tool" | "invalid_arguments" | "fail_closed";

export type UpstreamErrorCode =
  | "principal_resolve_failed"
  | "pdp_failed"
  | "upstream_failed"
  | "upstream_timeout"
  | "upstream_reported_error"
  | "upstream_invalid_result"
  | "request_cancelled"
  | "internal_error";

export type AuditEvent =
  | {
      readonly kind: "authorize";
      readonly requestId: string;
      readonly toolName: string;
      readonly decision: "allow" | "deny";
      readonly reasons: readonly string[];
      readonly code?: AuthorizeDenyCode;
      readonly agentId: string;
      readonly onBehalfOf?: string;
      readonly argumentsDigest?: string;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "upstream_ok";
      readonly requestId: string;
      readonly toolName: string;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "upstream_error";
      readonly requestId: string;
      readonly toolName: string;
      readonly code: UpstreamErrorCode;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "deny_response";
      readonly requestId: string;
      readonly toolName: string;
      readonly timestamp: Date;
    };

/** Rejects (throws `AuditError`) on every failure; never retries. A rejection is a deny upstream. */
export type AuditSink = {
  record(event: AuditEvent): Promise<void>;
};

// --- Sink ---------------------------------------------------------------------------------

export type AuditSinkConfig = {
  /** Drizzle client from @mcpshield/db. The caller owns the connection lifecycle. */
  readonly db: Database;
  /** `lock_timeout` and `statement_timeout` of each write, ms. Integer 1000..60000, default 5000. */
  readonly timeoutMs?: number;
};

// --- Verification -------------------------------------------------------------------------

export type VerifyBreakReason =
  | "gap"
  | "wrong_prev_hash"
  | "wrong_hash"
  | "column_mismatch"
  | "anchor_mismatch"
  | "non_monotonic_time";

export type VerifyBreak = {
  readonly sequenceNumber: bigint;
  readonly reason: VerifyBreakReason;
  /**
   * Hashes as lowercase hex; for `gap` the sequence numbers in decimal; for
   * `non_monotonic_time` ISO timestamps. Absent for `column_mismatch` (no row values echoed).
   */
  readonly expected?: string;
  readonly actual?: string;
};

export type VerifyReport = {
  /** No hard break (every reason except `non_monotonic_time`) in the range. */
  readonly valid: boolean;
  /** Rows that passed every hard check. */
  readonly checked: number;
  /** The first hard break; checking stops there. */
  readonly firstBreakAt?: VerifyBreak;
  /** Soft: the first `occurred_at` earlier than its predecessor. Never affects `valid`. */
  readonly firstTimeAnomalyAt?: VerifyBreak;
  /** The last verified row: anchor it outside the database to detect a truncated tail. */
  readonly head?: { readonly sequenceNumber: bigint; readonly hash: string };
};

export type VerifyConfig = {
  readonly db: Database;
  /** First sequence number to check, >= 1; default 1 (the genesis row). */
  readonly fromSequence?: bigint;
  /** Last sequence number to check, inclusive. */
  readonly toSequence?: bigint;
  /** Rows per read, integer 1..10000; default 1000. */
  readonly batchSize?: number;
  /**
   * A head recorded earlier and kept outside the database (a previous report's `head`). The row
   * with this sequence number must exist in the range and carry this hash, otherwise
   * `anchor_mismatch`. Without an anchor a truncated tail, an emptied table or a fully
   * recomputed chain cannot be told from a genuine one.
   */
  readonly expectedHead?: { readonly sequenceNumber: bigint; readonly hash: string };
  /** `statement_timeout` of each read, ms. Integer 1000..300000, default 30000. */
  readonly timeoutMs?: number;
};

// --- Errors -------------------------------------------------------------------------------

export type AuditErrorCode =
  | "invalid_event"
  | "invalid_argument"
  | "non_canonicalizable_payload"
  | "serialization_failure"
  | "db_unavailable";
