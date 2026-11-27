/**
 * @mcpshield/security-ir — one backend-agnostic model of a security requirement (Security IR),
 * lifted from policy-compiler proposals, lowered deterministically to Cedar, a database policy
 * spec, a network egress spec and a data-flow spec, and checked for four-layer consistency.
 * Nothing here throws to the caller: every entry point returns a result with fixed codes and no
 * policy or data literals.
 */
export {
  canonicalJson,
  contentId,
  isSafeText,
  type PlainSnapshot,
  snapshotPlain,
} from "./canonical";
export { CHECK_LATTICE_BUDGET, crossLayerCheck } from "./cross-layer";
export {
  classesRestrictedByDeny,
  createFlowOracle,
  LATTICE_BUDGET,
  MAX_INVISIBLE_ATOMS,
  reachableLabels,
  requestLattice,
  restrictedClasses,
  type EgressVerdict,
  type FlowOracle,
  type FlowQuestion,
  type FlowVerdict,
  type Lattice,
  type Reach,
} from "./flow-semantics";
export { liftToIR, type IRVocabulary, type NetworkBindings, type StorageBindings } from "./lift";
export { cedarLowering } from "./lower-cedar";
export { ANY_AGENT_ROLE, databaseLowering, roleIdFor, SESSION_SETTINGS } from "./lower-database";
export { dataFlowLowering, FLOW_SINKS } from "./lower-dataflow";
export { networkLowering } from "./lower-network";
export {
  conditionHolds,
  evaluateIR,
  ruleApplies,
  type IRArgumentValue,
  type IRDecision,
  type IRRequest,
} from "./semantics";
export {
  buildRule,
  hostSchema,
  type IRValidation,
  isLoopbackHost,
  isValidHost,
  parseIpv6,
  portSchema,
  protocolSchema,
  type RuleContent,
  validateIR,
  zoneSchema,
} from "./validate";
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
  DataFlow,
  DataFlowPolicySpec,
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
  EndpointDecl,
  FlowChannel,
  FlowSink,
  IRAction,
  IRArgumentType,
  IRRule,
  LayerEnforcement,
  LayerName,
  LiftErrorCode,
  LiftResult,
  Lowering,
  LoweringErrorCode,
  LoweringResult,
  LoweringTrace,
  NetworkPermit,
  NetworkPolicySpec,
  NetworkRestriction,
  NetworkWithheld,
  NetworkZone,
  Obligation,
  ResourceDecl,
  RuleEnforcement,
  SecurityPolicyIR,
  SessionFact,
  SubjectDecl,
  TargetSelector,
  ToolDecl,
} from "./types";
