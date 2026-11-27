import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";

import {
  buildWorker,
  faultyCedarWorkerEntry,
  packageWorkerEntry,
  pepTestBundleDir,
} from "@mcpshield/pep/testing";
import type { TestProject } from "vitest/node";

import type { HardenedWorkerPaths } from "./hardened-workers";

/**
 * Builds the worker bundles the hardened-server tests start: the real worker and the
 * faulty-Cedar worker. They go to a folder of this run inside this package's area under
 * `packages/pep` (where the bundles' externals resolve), never to pep's own `dist` or test cache,
 * and never to a folder another vitest process shares: a parallel `turbo run test` or a second
 * local run cannot write or delete each other's bundles.
 */
export async function setup(project: TestProject): Promise<() => Promise<void>> {
  const base = pepTestBundleDir("mcpshield-server-factory");
  await mkdir(base, { recursive: true });
  const runDir = await mkdtemp(join(base, "run-"));
  const paths: HardenedWorkerPaths = {
    real: join(runDir, "worker.mjs"),
    faulty: join(runDir, "faulty-cedar-worker.mjs"),
  };
  await Promise.all([
    buildWorker({ entry: packageWorkerEntry(), outfile: paths.real }),
    buildWorker({ entry: faultyCedarWorkerEntry(), outfile: paths.faulty }),
  ]);
  project.provide("hardenedWorkers", paths);
  return async () => {
    await rm(runDir, { recursive: true, force: true });
  };
}
