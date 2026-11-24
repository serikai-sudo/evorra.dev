import { defineConfig, devices } from "@playwright/test";

// Dedicated ports so e2e never attaches to a running dev server.
const API_PORT = 4100;
const WEB_PORT = 3100;
const HOST = "127.0.0.1";
const isCI = process.env["CI"] === "true";

export default defineConfig({
  testDir: "./e2e",
  forbidOnly: isCI,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: `http://${HOST}:${String(WEB_PORT)}`,
    trace: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  // Runs the production builds (turbo: test:e2e depends on both builds).
  webServer: [
    {
      command: "node ../api/dist/main.js",
      url: `http://${HOST}:${String(API_PORT)}/health`,
      env: { PORT: String(API_PORT), HOST },
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: `next start --hostname ${HOST} --port ${String(WEB_PORT)}`,
      url: `http://${HOST}:${String(WEB_PORT)}`,
      env: { API_URL: `http://${HOST}:${String(API_PORT)}` },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
