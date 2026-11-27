import { fileURLToPath } from "node:url";

import { PepError } from "../types";

/**
 * `@mcpshield/pep/testing` — test infrastructure for packages that compose the worker PDP:
 * the worker bundler and a faulty-Cedar worker (real Cedar with a fault injected by tool id).
 * Test-only: nothing here belongs in a runtime path.
 */
export {
  buildWorker,
  type BuildWorkerOptions,
  packageWorkerEntry,
  packageWorkerOutfile,
} from "../build-worker";

/** Entry of the faulty-Cedar worker, to be bundled with `buildWorker`. */
export function faultyCedarWorkerEntry(): URL {
  return new URL("./faulty-cedar-worker.ts", import.meta.url);
}

/** Consumers' folders carry the project prefix; pep's own test cache (`mcpshield-pep`) is reserved. */
const BUNDLE_DIR_NAME = /^mcpshield-[a-z0-9][a-z0-9-]{0,52}$/;
const RESERVED_BUNDLE_DIRS: ReadonlySet<string> = new Set(["mcpshield-pep"]);

/**
 * The base folder below `packages/pep` for a consumer's test bundles. The bundle's externals
 * (Cedar WASM, zod) resolve from the bundle's own location, so it must live under pep; a folder
 * per consumer keeps two packages apart, and the consumer creates a unique run folder inside it
 * (`mkdtemp`) so two of its own test processes never share a bundle either.
 */
export function pepTestBundleDir(name: string): string {
  if (!BUNDLE_DIR_NAME.test(name) || RESERVED_BUNDLE_DIRS.has(name)) {
    throw new PepError("invalid_config", "name");
  }
  return fileURLToPath(new URL(`../../node_modules/.cache/${name}/`, import.meta.url));
}
