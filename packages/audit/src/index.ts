/**
 * @mcpshield/audit — append-only, tamper-evident audit log.
 * Postgres sink with an application-side SHA-256 hash chain over RFC 8785 canonical JSON, and a
 * verifier that does not trust the database.
 */
export { AuditError } from "./errors";
export { canonicalize, computeEventHash, GENESIS_HASH } from "./hash";
export { createPostgresAuditSink } from "./postgres-sink";
export { verifyAuditChain } from "./verify";
export type {
  AuditErrorCode,
  AuditEvent,
  AuditSink,
  AuditSinkConfig,
  AuthorizeDenyCode,
  UpstreamErrorCode,
  VerifyBreak,
  VerifyBreakReason,
  VerifyConfig,
  VerifyReport,
} from "./types";
