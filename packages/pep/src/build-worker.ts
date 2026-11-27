import { mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { build } from "esbuild";

/**
 * Bundles a worker entry into one ESM file Node can start directly. policy-engine is a
 * source-only workspace package with extensionless imports, so the worker cannot be loaded as
 * TypeScript by Node; it is bundled instead, with only two externals left to Node's resolver:
 * Cedar WASM (reads its .wasm from disk through __dirname; must stay a real package) and zod.
 * This file imports nothing local so that `node src/build-worker.ts` runs on Node's own type
 * stripping without a build of its own.
 */

export const WORKER_EXTERNALS: readonly string[] = ["@cedar-policy/cedar-wasm", "zod"];

export type BuildWorkerOptions = {
  readonly entry: string | URL;
  readonly outfile: string;
};

function toPath(value: string | URL): string {
  return typeof value === "string" ? value : fileURLToPath(value);
}

export async function buildWorker(options: BuildWorkerOptions): Promise<void> {
  await mkdir(dirname(options.outfile), { recursive: true });
  await build({
    entryPoints: [toPath(options.entry)],
    outfile: options.outfile,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node24",
    external: [...WORKER_EXTERNALS],
    legalComments: "none",
    logLevel: "silent",
    sourcemap: false,
    write: true,
  });
}

/** The package's own worker entry and its published location (`exports["./worker"]`). */
export function packageWorkerEntry(): URL {
  return new URL("./worker.ts", import.meta.url);
}

export function packageWorkerOutfile(): string {
  return fileURLToPath(new URL("../dist/worker.mjs", import.meta.url));
}

const script = process.argv[1];
if (script !== undefined && pathToFileURL(resolve(script)).href === import.meta.url) {
  await buildWorker({ entry: packageWorkerEntry(), outfile: packageWorkerOutfile() });
}
