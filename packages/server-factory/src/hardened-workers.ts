import { inject } from "vitest";

/** Paths of the worker bundles built once per test run by the global setup, read via `inject`. */
export type HardenedWorkerPaths = {
  /** The real worker (`packageWorkerEntry()`), the bytes `pnpm --filter @mcpshield/pep build` produces. */
  readonly real: string;
  /** Real Cedar with faults injected by tool id (`crash`, `hang`, `throw-uncaught`). */
  readonly faulty: string;
};

declare module "vitest" {
  export interface ProvidedContext {
    hardenedWorkers: HardenedWorkerPaths;
  }
}

export function hardenedWorkerPaths(): HardenedWorkerPaths {
  return inject("hardenedWorkers");
}
