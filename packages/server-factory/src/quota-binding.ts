import { createTokenBucketQuota, type TokenBucketQuota } from "@mcpshield/pep/primitives";

import type { QuotaConfig } from "./types";

/**
 * Domain 15: the per-principal quota, bound into the `tools/call` path. The primitive validates
 * its own config synchronously and precisely, so this file does not re-validate it — a second
 * schema would only drift from the first. `admit` never throws: anything the quota cannot grant
 * is a refusal, and a refusal is a deny.
 */

export type QuotaGate = {
  /** True when a token was taken for this principal. Never throws. */
  readonly admit: (agentId: string) => boolean;
  readonly close: () => void;
};

/**
 * Builds the gate, or `undefined` when the config has no quota. `onInvalid` is called with no
 * argument when the primitive refuses the config, so the caller raises its own error type
 * without the primitive's field name reaching the thrown text.
 */
export function createQuotaGate(config: unknown, onInvalid: () => never): QuotaGate | undefined {
  if (config === undefined) {
    return undefined;
  }
  let quota: TokenBucketQuota;
  try {
    quota = createTokenBucketQuota(config as QuotaConfig);
  } catch {
    // `PepError` names the offending field; the caller raises its own error so that name does
    // not reach the thrown text.
    onInvalid();
  }
  return Object.freeze({
    admit: (agentId: string): boolean => {
      try {
        return quota.acquire(agentId).ok;
      } catch {
        // The primitive does not throw; if it ever did, the request is refused.
        return false;
      }
    },
    close: (): void => {
      try {
        quota.close();
      } catch {
        // Closing is best effort: the gate is being discarded anyway.
      }
    },
  });
}
