/**
 * @mcpshield/pep — Policy Enforcement Point.
 * Step pep.1: the policy-engine PDP served from a worker thread, with a deadline per decision,
 * crash-safety (a Cedar trap or worker crash costs one deny and a respawn, never the process)
 * and a bounded respawn budget. The public contract is policy-engine's `PolicyEngine`.
 */
export { createEnforcementPdp, defaultWorkerPath } from "./enforcement-pdp";
export { PEP_MESSAGES, PROTOCOL_LIMITS } from "./protocol";
export {
  type EnforcementPdp,
  type PepConfig,
  PepError,
  type PepErrorCode,
  type PepFailure,
  type PepState,
  type PepStatus,
} from "./types";
