/**
 * @mcpshield/policy-engine — Policy Decision Point.
 * Deny-by-default, fail-closed, deterministic. Stable contract for policy-compiler and pep;
 * the evaluation backend (Cedar) is an implementation detail.
 */
export { ADMISSION_EXAMPLE_POLICY } from "./admission-example-policy";
export { buildAdmissionSchemaV1 } from "./admission-schema-v1";
export { createPolicyEngine } from "./engine";
export { snapshotPlainData, type Snapshot } from "./input";
export { buildAuthzSchemaV1, SchemaSpecError } from "./schema-v1";
export type {
  AdmissionAction,
  AdmissionAuthzContext,
  AdmissionAuthzRequest,
  AdmissionOutcome,
  AgentEntity,
  AgentRef,
  ApplicationEntity,
  ApplicationRef,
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
  PlatformEntity,
  PlatformRef,
  PolicyEngine,
  PolicySet,
  ToolArgumentsSpec,
  ToolCallAuthzRequest,
  ToolEntity,
  ToolRef,
  UserEntity,
  UserRef,
  ValidationBundle,
  ValidationResult,
} from "./types";
