/**
 * @mcpshield/pep — Policy Enforcement Point.
 * Step pep.1: the policy-engine PDP served from a worker thread, with a deadline per decision,
 * crash-safety (a Cedar trap or worker crash costs one deny and a respawn, never the process)
 * and a bounded respawn budget. The public contract is policy-engine's `PolicyEngine`.
 * Step pep.2: `withDeadline` and `createConcurrencyLimiter`, the port-level primitives
 * server-factory applies to its resolver, audit sink and request admission (also exported on
 * their own as `@mcpshield/pep/primitives`).
 */
export {
  CONCURRENCY_LIMITS,
  type ConcurrencyLimiter,
  type ConcurrencyLimiterConfig,
  createConcurrencyLimiter,
  DEADLINE_LIMITS,
  type DeadlineFailure,
  type DeadlineOptions,
  type DeadlineOutcome,
  type LimitFailure,
  type LimitOutcome,
  type TimerPort,
  withDeadline,
} from "./primitives";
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
