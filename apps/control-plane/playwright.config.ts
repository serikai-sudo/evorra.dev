import { generateKeyPairSync } from "node:crypto";

import { defineConfig, devices } from "@playwright/test";

// Dedicated ports so e2e never attaches to a running dev server.
const API_PORT = 4100;
const WEB_PORT = 3100;
const HOST = "127.0.0.1";
const isCI = process.env["CI"] === "true";

/**
 * One operator key pair for the run. The server verifies sessions with it and the global setup
 * mints one with it, so the signed in screens are reached with a token this deployment accepts
 * rather than with a test door in the server.
 *
 * Generated here instead of committed: a key in the repository is a key in every clone.
 */
const { privateKey } = generateKeyPairSync("ed25519");
const OPERATOR = {
  MCPSHIELD_OPERATOR_SESSION_KEY: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  MCPSHIELD_OPERATOR_AUDIENCE: "evorra-control-plane",
  MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "evorra-control-plane",
  // 32 bytes of zero would be refused as an unfilled placeholder, so this is a real value. No
  // TOTP seed is unwrapped in this suite; the key only has to let the contour come up.
  MCPSHIELD_OPERATOR_TOTP_KEY: "5f1d3a9c7e204b86a1c0d4f27b839e5610cc47ab92f0e3d58176b4a2c9e0d3f8",
};

// The global setup reads them from its own process.
Object.assign(process.env, OPERATOR);

export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  forbidOnly: isCI,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: `http://${HOST}:${String(WEB_PORT)}`,
    trace: "off",
  },
  projects: [
    // The public page and the gate in front of the console: no session on purpose.
    {
      name: "anonymous",
      // Anchored to the top of `e2e/`: the hosted-db suite has an `apply.spec.ts` of its own.
      testMatch: /[\\/]e2e[\\/](public|apply|apply-status)\.spec\.ts$/,
      use: { ...devices["Desktop Chrome"] },
    },
    {
      name: "operator",
      // A project's own `testIgnore` replaces the config's, so the hosted suites — which have
      // their own configs, servers and ports — are listed here, not at the top level.
      testIgnore: [
        /(public|apply|reviewer|operator-role)\.spec\.ts/,
        /[\\/]e2e[\\/]hosted(-db)?[\\/]/,
      ],
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.auth/operator.json" },
    },
    // A session that may read and may not change the register.
    {
      name: "reviewer",
      testMatch: /reviewer\.spec\.ts/,
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.auth/reviewer.json" },
    },
    // A session holding the middle role. The project above is called `operator` and carries an
    // admin's session, which is why this one is named for the role rather than renamed into it:
    // the distinction it proves is that approving a policy version and changing who holds `admin`
    // are not the same right.
    {
      name: "operator-role",
      testMatch: /operator-role\.spec\.ts/,
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.auth/operator-role.json" },
    },
  ],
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
      env: {
        EVORRA_FIXTURE_MODE: "true",
        API_URL: `http://${HOST}:${String(API_PORT)}`,
        ...OPERATOR,
      },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
