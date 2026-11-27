import type { AuthorizationBundle, AuthzRequest, ValidationBundle } from "@mcpshield/policy-engine";

import { createEnforcementPdp } from "../enforcement-pdp";
import type { EnforcementPdp, PepConfig } from "../types";
import { NORTH_STAR_BUNDLE } from "./fixtures";
import { workerPaths } from "./workers";

/** Shared helpers for tests that drive a real or a chaos worker. */

/** The chaos worker's allow names `chaos`, so the bundle must carry a policy of that id. */
export const CHAOS_BUNDLE: ValidationBundle = {
  policies: { chaos: "permit (principal, action, resource);" },
  schema: "chaos",
};
export const CHAOS_AUTHZ_BUNDLE: AuthorizationBundle = { ...CHAOS_BUNDLE, entities: [] };

type Overrides = Partial<Omit<PepConfig, "workerPath">>;

/** The real worker through the default path (`dist/worker.mjs`, built by global-setup). */
export function realPdp(overrides: Overrides = {}): Promise<EnforcementPdp> {
  return createEnforcementPdp({ bundle: NORTH_STAR_BUNDLE, ...overrides });
}

export function chaosPdp(overrides: Overrides = {}): Promise<EnforcementPdp> {
  return createEnforcementPdp({
    bundle: CHAOS_BUNDLE,
    workerPath: workerPaths().chaos,
    ...overrides,
  });
}

/** The chaos worker reads its command from the tool id. */
export function chaosRequest(command: string): AuthzRequest {
  return {
    principal: { type: "Agent", id: "chaos-bot" },
    action: "invokeTool",
    resource: { type: "Tool", id: command },
    context: { branch: "almaty", hour: 10, dataClass: "pii", arguments: {} },
  };
}

export async function pollUntil(predicate: () => boolean, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error("condition not reached in time");
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** Counts unhandled rejections while installed; a correct PDP produces none. */
export function rejectionGuard(): {
  readonly install: () => void;
  readonly uninstall: () => number;
} {
  let count = 0;
  const handler = (): void => {
    count += 1;
  };
  return {
    install: () => {
      process.on("unhandledRejection", handler);
    },
    uninstall: () => {
      process.off("unhandledRejection", handler);
      return count;
    },
  };
}
