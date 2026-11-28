import type { PolicyEngine, ValidationBundle } from "@mcpshield/policy-engine";

/**
 * Public contract of the Policy Enforcement Point's PDP: the policy-engine contract, served by
 * a Cedar instance that lives in a worker thread. No Cedar types appear here.
 */

export type PepConfig = {
  /** The bundle the worker validates once at start; `validate` of this bundle is served from cache. */
  readonly bundle: ValidationBundle;
  /** Deadline of one `authorize`/`validate` round trip, ms (50..60000, default 1000). */
  readonly authorizeTimeoutMs?: number;
  /** Deadline for a worker to load Cedar and report ready, ms (1000..120000, default 15000). */
  readonly startupTimeoutMs?: number;
  /** Consecutive failures after which the PDP stops respawning and answers deny (1..20, default 3). */
  readonly maxConsecutiveFailures?: number;
  /**
   * How long the PDP stays `broken` before it tries one respawn, ms (5000..3_600_000, default
   * 60000). The respawn is the probe: the worker has to load Cedar and validate the bundle. It
   * does not refund the failure budget, so the first failure after it returns the PDP to
   * `broken`, and the first answer a worker serves restores the budget.
   */
  readonly recoveryCooldownMs?: number;
  /** V8 old-generation heap limit of the worker, MiB (64..4096, default 256). Best effort. */
  readonly workerMemoryMb?: number;
  /** Worker entry (`dist/worker.mjs`); defaults to the package's own build. */
  readonly workerPath?: string | URL;
};

export type PepState = "ready" | "restarting" | "half_open" | "broken" | "closed";

export type PepFailure =
  | "deadline"
  | "worker_exit"
  | "worker_error"
  | "resource_limit"
  | "poisoned"
  | "invalid_reply"
  | "startup_failed";

export type PepStatus = {
  readonly state: PepState;
  /** Workers spawned after the first one, recovery attempts included. */
  readonly respawns: number;
  /** Failures since the last answer a worker gave; reaching the budget makes the PDP `broken`. */
  readonly consecutiveFailures: number;
  readonly lastFailure?: PepFailure;
  /** Respawns attempted out of `broken` after a cooldown. */
  readonly halfOpenAttempts: number;
  /** When the cooldown in flight will attempt the next one (`Date.now()` scale). */
  readonly nextProbeAt?: number;
};

/** The policy-engine contract plus lifecycle and observability of the worker behind it. */
export type EnforcementPdp = PolicyEngine & {
  readonly status: () => PepStatus;
  /** Resolves once the PDP is `ready`, `broken` or `closed`; waits out a respawn in flight. */
  readonly whenReady: () => Promise<void>;
  /** Terminates the worker; afterwards every decision is deny. Idempotent. */
  readonly close: () => Promise<void>;
};

export type PepErrorCode = "invalid_config" | "worker_unavailable";

/**
 * Thrown only at construction time (`createEnforcementPdp`, `createConcurrencyLimiter`); the
 * message carries the code and a field name at most.
 */
export class PepError extends Error {
  readonly code: PepErrorCode;

  constructor(code: PepErrorCode, field?: string) {
    super(field === undefined ? code : `${code}: ${field}`);
    this.name = "PepError";
    this.code = code;
  }
}
