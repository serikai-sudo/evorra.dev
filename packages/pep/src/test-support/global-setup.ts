import { rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import type { TestProject } from "vitest/node";

import { buildWorker, packageWorkerEntry, packageWorkerOutfile } from "../build-worker";
import type { PepWorkerPaths } from "./workers";

/**
 * Builds the two worker bundles once per test run. The real worker goes to its canonical
 * `dist/worker.mjs` (the same bytes `pnpm build` produces), so tests also exercise the default
 * path resolution; the test-only chaos worker goes to the package's node_modules cache. Both
 * places sit below `packages/pep`, where Node resolves the bundle's externals (zod, Cedar). A
 * bundle in the OS temp folder could not.
 */
const CACHE_DIR = fileURLToPath(
  new URL("../../node_modules/.cache/mcpshield-pep/", import.meta.url),
);

export async function setup(project: TestProject): Promise<() => Promise<void>> {
  const paths: PepWorkerPaths = {
    worker: packageWorkerOutfile(),
    chaos: join(CACHE_DIR, "chaos-worker.mjs"),
  };
  await Promise.all([
    buildWorker({ entry: packageWorkerEntry(), outfile: paths.worker }),
    buildWorker({ entry: new URL("./chaos-worker.ts", import.meta.url), outfile: paths.chaos }),
  ]);
  project.provide("pepWorkers", paths);
  return async () => {
    await rm(CACHE_DIR, { recursive: true, force: true });
  };
}
