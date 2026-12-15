/**
 * @mcpshield/audit — append-only, tamper-evident audit log.
 * Postgres sink with an application-side SHA-256 hash chain over RFC 8785 canonical JSON, and a
 * verifier that does not trust the database.
 */
export {
  canonicalCheckpointRoot,
  CHECKPOINT_DOMAIN,
  CHECKPOINT_POLICY_DEFAULTS,
  CHECKPOINT_VERSION,
  CheckpointError,
  checkpointSchema,
  checkpointSequenceOf,
  checkpointSignatureSchema,
  createCheckpointWriter,
  decodeCheckpointSignature,
  isCanonicalCheckpoint,
  isIsoInstant,
  MAX_CHECKPOINT_SEQUENCE,
  readLatestSignedCheckpoint,
  signedCheckpointSchema,
  type AuditCheckpoint,
  type CheckpointErrorCode,
  type CheckpointPolicy,
  type CheckpointSignature,
  type CheckpointSigner,
  type CheckpointSkipReason,
  type CheckpointTick,
  type CheckpointVerifier,
  type CheckpointWriter,
  type CheckpointWriterConfig,
  type SignedCheckpoint,
} from "./checkpoints";
export { AuditError } from "./errors";
export {
  MAX_PAYLOAD_BYTES,
  PLATFORM_ADMISSION_PRINCIPAL,
  prepareEvent,
  storedPayload,
  type PreparedEvent,
} from "./event";
export { canonicalize, computeEventHash, GENESIS_HASH, genesisHash } from "./hash";
export {
  buildOperatorEvent,
  createOperatorAuditWriter,
  operatorRequestId,
  recordOperatorAction,
  type OperatorActionInput,
  type OperatorAuditWriter,
} from "./operator-events";
export {
  createAuditAppender,
  createPostgresAuditSink,
  createTransactionalAuditAppender,
  type TransactionalAuditAppender,
} from "./postgres-sink";
export {
  checkChainSegment,
  verifyAuditChain,
  type ChainAnchor,
  type ChainRow,
  type SegmentResult,
} from "./verify";
export {
  ACCOUNT_EVENT_KINDS,
  OPERATOR_EVENT_KINDS,
  OPERATOR_OUTCOMES,
  OPERATOR_ROLES,
  POLICY_EVENT_KINDS,
  TENANT_EVENT_KINDS,
} from "./types";
export type {
  AccountEventKind,
  AuditErrorCode,
  AuditEvent,
  AuditRecord,
  AuditSink,
  AuditSinkConfig,
  AuthorizeDenyCode,
  OperatorEvent,
  OperatorEventKind,
  OperatorOutcome,
  OperatorRoleName,
  TenantEventKind,
  UpstreamErrorCode,
  VerifyBreak,
  VerifyBreakReason,
  VerifyConfig,
  VerifyReport,
} from "./types";
