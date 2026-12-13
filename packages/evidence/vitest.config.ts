import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
    /**
     * `verify-v2.test.ts` proves determinism by verifying one passport eleven times, and each
     * verification re-derives the four layers, re-runs the cross-layer check and the 25-domain
     * coverage, and checks three nested signatures. That is ~340 ms in isolation and 29 s for the
     * file under two concurrent CI runs of one commit, where the five-second default failed. The
     * budget is explicit, not a retry: a verification that genuinely hangs still fails.
     */
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
