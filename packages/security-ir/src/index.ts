/**
 * @mcpshield/security-ir — one backend-agnostic model of a security requirement (Security IR),
 * lifted from policy-compiler proposals, lowered deterministically to Cedar and to a database
 * policy spec, and checked for cross-layer consistency. Nothing here throws to the caller: every
 * entry point returns a result with fixed codes and no policy or data literals.
 */
export { canonicalJson, contentId } from "./canonical";
export { crossLayerCheck } from "./cross-layer";
export { liftToIR, type IRVocabulary, type StorageBindings } from "./lift";
export { cedarLowering } from "./lower-cedar";
export { ANY_AGENT_ROLE, databaseLowering, roleIdFor, SESSION_SETTINGS } from "./lower-database";
export { evaluateIR, type IRArgumentValue, type IRDecision, type IRRequest } from "./semantics";
export { buildRule, validateIR, type IRValidation, type RuleContent } from "./validate";
export type {
  ArgumentDecl,
  ArgumentTest,
  Atom,
  BranchDecl,
  CedarBundle,
  ColumnDecl,
  Condition,
  ConsistencyCode,
  ConsistencyFinding,
  ConsistencyReport,
  DatabaseEnforcement,
  DatabasePolicySpec,
  DataClassDecl,
  DataClassId,
  DataEffect,
  DataOperation,
  DatasetDecl,
  DbCommand,
  DbGrant,
  DbPredicate,
  DbPrivilege,
  DbRevoke,
  DbRole,
  DbRowPolicy,
  DbTable,
  IRAction,
  IRArgumentType,
  IRRule,
  LayerName,
  LiftErrorCode,
  LiftResult,
  Lowering,
  LoweringErrorCode,
  LoweringResult,
  LoweringTrace,
  Obligation,
  ResourceDecl,
  SecurityPolicyIR,
  SessionFact,
  SubjectDecl,
  TargetSelector,
  ToolDecl,
} from "./types";
