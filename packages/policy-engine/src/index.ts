/**
 * @mcpshield/policy-engine — Policy Decision Point.
 * Deny-by-default, fail-closed, deterministic. Stable contract for policy-compiler and pep;
 * the evaluation backend (Cedar) is an implementation detail.
 */
export { createPolicyEngine } from "./engine";
export { snapshotPlainData, type Snapshot } from "./input";
export { buildAuthzSchemaV1, SchemaSpecError } from "./schema-v1";
export type {
  AgentEntity,
  AgentRef,
  ArgumentSpec,
  ArgumentType,
  ArgumentValue,
  AuthorizationBundle,
  AuthzAction,
  AuthzContext,
  AuthzDecision,
  AuthzRequest,
  DataClass,
  DataResourceEntity,
  DataResourceRef,
  Diagnostic,
  DiagnosticCode,
  EngineInfo,
  Entity,
  EntityRef,
  EntityStore,
  PolicyEngine,
  PolicySet,
  ToolArgumentsSpec,
  ToolEntity,
  ToolRef,
  UserEntity,
  UserRef,
  ValidationBundle,
  ValidationResult,
} from "./types";
