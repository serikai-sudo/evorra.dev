import { inject } from "vitest";

/** Paths of the worker bundles built once per test run by global-setup, read through `inject`. */
export type PepWorkerPaths = {
  readonly worker: string;
  readonly chaos: string;
};

declare module "vitest" {
  export interface ProvidedContext {
    pepWorkers: PepWorkerPaths;
  }
}

export function workerPaths(): PepWorkerPaths {
  return inject("pepWorkers");
}
