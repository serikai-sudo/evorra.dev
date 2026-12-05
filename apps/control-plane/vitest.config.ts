import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  // Next's tsconfig keeps `jsx: "preserve"` for its own compiler, and Vite reads that setting per
  // file ahead of any option here. A test that imports a component needs the JSX compiled, so the
  // runner is pointed at a tsconfig that differs in exactly that one setting.
  tsconfig: "tsconfig.vitest.json",
  test: {
    include: ["src/**/*.test.ts"],
    environment: "node",
    testTimeout: 60_000,
  },
});
