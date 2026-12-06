import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
    /**
     * Each gate run builds a real composition — Cedar, an MCP server, an in-memory transport — and
     * drives twenty attacks through it, several of them with fifty concurrent calls. Under the full
     * monorepo gate those runs share the machine with every other package's suite, and the default
     * five seconds is a budget for the machine rather than for the work. The attack timeout that
     * is part of the gate's own semantics is unaffected: it lives in `gate.ts` and stays at 5 s.
     */
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
