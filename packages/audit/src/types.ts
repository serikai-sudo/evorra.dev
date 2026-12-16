import type { Database } from "@mcpshield/db";

import type { CheckpointVerifier } from "./checkpoints";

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
  /** The per-principal quota of the server factory granted nothing for this request. */
  | "resource_exhausted"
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

/**
 * What an operator did to the policy (domain 20, step 20a). A separate type from `AuditEvent`
 * **on purpose**: that one mirrors the port of @mcpshield/server-factory byte for byte, and the
 * factory must not start declaring events it never emits. Both go into the same table and the
 * same hash chain, so one `verifyAuditChain` and one set of checkpoints covers an operator's
 * decisions and an agent's calls together, in the order they happened.
 *
 * There is no tool here — an operator changes a policy or an account, they do not invoke a tool —
 * so `tool_name` is NULL (migrations 0004 and 0007) and `requestId` is an `op-` identifier rather
 * than a call id.
 */
export const OPERATOR_EVENT_KINDS = [
  "operator_login",
  "policy_proposed",
  "policy_approved",
  "policy_deployed",
  "operator_invited",
  "operator_activated",
  "role_changed",
  "operator_deactivated",
  "tenant_provisioned",
] as const;

export type OperatorEventKind = (typeof OPERATOR_EVENT_KINDS)[number];

/**
 * How an attempt ended. A closed set of codes, never free text: an audit record says that a
 * login failed, not which byte of the password was wrong.
 */
export const OPERATOR_OUTCOMES = [
  "success",
  "invalid_credentials",
  "invalid_totp",
  "rate_limited",
  "insufficient_role",
] as const;

export type OperatorOutcome = (typeof OPERATOR_OUTCOMES)[number];

/** The three kinds that are about one policy version, as opposed to a login. */
export const POLICY_EVENT_KINDS = [
  "policy_proposed",
  "policy_approved",
  "policy_deployed",
] as const;

export type PolicyEventKind = (typeof POLICY_EVENT_KINDS)[number];

/**
 * The four kinds that are about who may sign in at all, rather than about a policy. An admin
 * invites a person and later changes their role or deactivates them; the invitee activates their
 * own account from the one-time link. Each one names the account it concerns in `subjectSub`,
 * which is a different person from the actor in three of the four cases.
 */
export const ACCOUNT_EVENT_KINDS = [
  "operator_invited",
  "operator_activated",
  "role_changed",
  "operator_deactivated",
] as const;

export type AccountEventKind = (typeof ACCOUNT_EVENT_KINDS)[number];

/**
 * The kind that is about a tenant rather than a person or a policy: a workspace provisioned from an
 * approved application (migration 0015) — by an admin on the reviewer list when a person approved
 * it, or by the admission pipeline's platform principal when the policy did. It names the
 * application and the workspace it became, and no `subjectSub` — the subject is a company, which
 * has no account yet. It is written to the platform chain, the rows with no workspace, because
 * provisioning is done to a tenant and not by one.
 */
export const TENANT_EVENT_KINDS = ["tenant_provisioned"] as const;

export type TenantEventKind = (typeof TENANT_EVENT_KINDS)[number];

/**
 * The roles an account can hold. Written out here rather than imported, for the reason the
 * subject predicate in `event.ts` gives: this package writes rows, and depending on
 * @mcpshield/identity would pull its whole graph in behind a list of three strings. It mirrors
 * the `roles <@ '["reviewer","operator","admin"]'` CHECK on `operator_accounts`.
 */
export const OPERATOR_ROLES = ["reviewer", "operator", "admin"] as const;

export type OperatorRoleName = (typeof OPERATOR_ROLES)[number];

type OperatorEventBase = {
  /** `op-<uuid>`: an operator action is not a tool call and has no call id. */
  readonly requestId: string;
  /** Who acted. The email identifies the action; the password and the TOTP seed never appear. */
  readonly operatorSub: string;
  readonly outcome: OperatorOutcome;
  readonly timestamp: Date;
};

/**
 * An operator action, as several shapes rather than one with optional fields: an approval that
 * names no version, a login that names one, or a role change that names only one side of the
 * change, is an incoherent record, and a reader of the trail cannot tell an incoherent record
 * from a true one. The discriminant decides which fields exist.
 *
 * The shapes constrain which fields are present, never how their values relate. Nothing here
 * refuses a record because the actor promoted themselves or because a role change changed
 * nothing: four-eyes is enforced where the action happens, and a chain that declined to record a
 * suspicious action would be worse than one that records it.
 */
export type OperatorEvent =
  | ({ readonly kind: "operator_login" } & OperatorEventBase)
  | ({
      readonly kind: PolicyEventKind;
      /** The policy version the action concerns. */
      readonly versionNumber: number;
      /** `contentId("ir", ir)` of that version, without the `ir-` prefix. */
      readonly irHash: string;
    } & OperatorEventBase)
  | ({
      /** An invitation issued by an admin, or the invitee activating that account themselves. */
      readonly kind: "operator_invited" | "operator_activated";
      /** The account the action concerns; for an activation, the actor's own. */
      readonly subjectSub: string;
      /** The roles the account is granted. */
      readonly roles: readonly OperatorRoleName[];
    } & OperatorEventBase)
  | ({
      readonly kind: "role_changed";
      readonly subjectSub: string;
      /** Both sides: a trail that named only the new roles could not show what was given up. */
      readonly fromRoles: readonly OperatorRoleName[];
      readonly toRoles: readonly OperatorRoleName[];
    } & OperatorEventBase)
  | ({
      readonly kind: "operator_deactivated";
      readonly subjectSub: string;
    } & OperatorEventBase)
  | ({
      readonly kind: TenantEventKind;
      /** The application decided by hand, `app_` and 22 base64url characters. */
      readonly applicationId: string;
      /** The workspace it became: the slug the applicant requested. */
      readonly workspaceId: string;
    } & OperatorEventBase);

/** Everything the chain carries. The sink port stays agent-only; the writer accepts both. */
export type AuditRecord = AuditEvent | OperatorEvent;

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
  /** A signed checkpoint pins this sequence number to a different hash. */
  | "checkpoint_mismatch"
  /** The row a signed checkpoint pins is not in the chain: a truncated tail or an emptied table. */
  | "checkpoint_truncated"
  /**
   * A supplied checkpoint is not usable as an anchor: malformed, hostile, or not signed by the
   * given key. One reason for all three, because none of them is an anchor.
   */
  | "checkpoint_bad_signature"
  | "non_monotonic_time";

export type VerifyBreak = {
  readonly sequenceNumber: bigint;
  readonly reason: VerifyBreakReason;
  /** Which of `expectedCheckpoints` is at fault; only on the `checkpoint_*` reasons. */
  readonly checkpointIndex?: number;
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
  /**
   * Whether this run was anchored outside the database, by a signed checkpoint or `expectedHead`.
   * Unanchored, `valid: true` cannot tell a genuine chain from a truncated or rebuilt one: a hash
   * chain holds no secret, so whoever can write to the table can also recompute it.
   */
  readonly anchored: boolean;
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
  /**
   * Signed checkpoints of this chain, kept outside the database (files, an external store, and
   * from step 5.1 the Evidence Passport). Each must be well-formed, signed by `checkpointVerifier`
   * and consistent with the row it pins, otherwise the report carries a `checkpoint_*` break. The
   * highest valid one anchors the run exactly as `expectedHead` does, and because the signature
   * cannot be forged by whoever holds the database, this is the anchor a regulator can rely on.
   */
  readonly expectedCheckpoints?: readonly unknown[];
  /** Required when `expectedCheckpoints` is non-empty: checkpoints are signed, so they need a key. */
  readonly checkpointVerifier?: CheckpointVerifier;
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
