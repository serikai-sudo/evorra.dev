/**
 * @mcpshield/security-gate — release gate. A corpus of attacks runs against the composition of a
 * compiled policy, server-factory, the PDP and a hash-chained audit trail; release only when every
 * attack is defeated.
 */
export { DEFAULT_CORPUS } from "./attacks";
export { createSecurityGate, SecurityGateError } from "./gate";
export type {
  Attack,
  AttackCategory,
  AttackContext,
  AttackOracle,
  AttackResult,
  AttackTarget,
  CallFixture,
  CallRequest,
  CategorySummary,
  ContextFixture,
  Observation,
  OracleCall,
  PdpCall,
  PrincipalFixture,
  RawObservation,
  RpcResponse,
  SecurityGate,
  SecurityGateConfig,
  SecurityReport,
  UpstreamCall,
} from "./types";
