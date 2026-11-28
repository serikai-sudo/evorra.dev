import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import * as primitives from "./primitives";

/** server-factory depends on this entry: it must stay free of the worker PDP and its runtime. */
describe("primitives entry: pure, without the worker PDP behind it", () => {
  it("imports neither Cedar, policy-engine runtime code, worker_threads nor the worker bundle", () => {
    const forbidden = [
      "@cedar-policy/cedar-wasm",
      "node:worker_threads",
      "worker_threads",
      "./enforcement-pdp",
      "./worker",
      "./protocol",
      "dist/worker",
    ];
    for (const file of ["primitives.ts", "deadline.ts", "concurrency.ts", "types.ts"]) {
      const source = readFileSync(new URL(`./${file}`, import.meta.url), "utf8");
      const imports = [...source.matchAll(/from "([^"]+)"/g)].map((match) => match[1] ?? "");
      for (const specifier of imports) {
        expect(
          forbidden.some((bad) => specifier.includes(bad)),
          `${file}: ${specifier}`,
        ).toBe(false);
      }
      // policy-engine may be imported for its types only (erased at runtime).
      for (const line of source.split("\n")) {
        if (line.includes("@mcpshield/policy-engine")) {
          expect(line, `${file}: ${line}`).toContain("import type");
        }
      }
    }
    expect(Object.keys(primitives).sort()).toEqual([
      "CONCURRENCY_LIMITS",
      "DEADLINE_LIMITS",
      "PepError",
      "QUOTA_LIMITS",
      "createConcurrencyLimiter",
      "createTokenBucketQuota",
      "withDeadline",
    ]);
  });
});
