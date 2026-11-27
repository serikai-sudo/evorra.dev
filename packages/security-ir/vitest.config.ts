import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
    // Matrix tests (equivalence, lattices, shadow, twin) run thousands of evaluations each; under
    // the full-monorepo gate they exceed the 5 s default. The budget is explicit, not a retry.
    testTimeout: 60_000,
  },
});
