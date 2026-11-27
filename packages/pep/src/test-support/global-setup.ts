import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import type { TestProject } from "vitest/node";

import { buildWorker, packageWorkerEntry, packageWorkerOutfile } from "../build-worker";
import type { PepWorkerPaths } from "./workers";

/**
 * Builds the two worker bundles once per test run. The real worker goes to its canonical
 * `dist/worker.mjs` (the same bytes `pnpm build` produces), so tests also exercise the default
 * path resolution; the test-only chaos worker goes to a folder of this run under the package's
 * node_modules cache. Both places sit below `packages/pep`, where Node resolves the bundle's
 * externals (zod, Cedar); a bundle in the OS temp folder could not. The run folder is unique
 * (`mkdtemp`), so two vitest processes of this package never share or delete each other's bundle.
 */
const CACHE_BASE = fileURLToPath(
  new URL("../../node_modules/.cache/mcpshield-pep/", import.meta.url),
);

export async function setup(project: TestProject): Promise<() => Promise<void>> {
  await mkdir(CACHE_BASE, { recursive: true });
  const runDir = await mkdtemp(join(CACHE_BASE, "run-"));
  const paths: PepWorkerPaths = {
    worker: packageWorkerOutfile(),
    chaos: join(runDir, "chaos-worker.mjs"),
  };
  await Promise.all([
    buildWorker({ entry: packageWorkerEntry(), outfile: paths.worker }),
    buildWorker({ entry: new URL("./chaos-worker.ts", import.meta.url), outfile: paths.chaos }),
  ]);
  project.provide("pepWorkers", paths);
  return async () => {
    await rm(runDir, { recursive: true, force: true });
  };
}
