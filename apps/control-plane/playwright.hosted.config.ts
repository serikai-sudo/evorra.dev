import { generateKeyPairSync } from "node:crypto";

import { defineConfig, devices } from "@playwright/test";

/**
 * The hosted demo without a register: `AUTH_PUBLIC_SIGNUP=1`, Google configured, and Google
 * itself replaced by `e2e/fake-google.ts` on loopback through the override that accepts nothing
 * but loopback. No Postgres, so this runs in the gate next to the operator-mode suite.
 *
 * What it can prove: the page changes with the mode, the flow starts with PKCE and a signed Lax
 * cookie scoped to its own path, the client secret never appears in a URL, and a round trip that
 * reaches the callback with no register behind it ends at the sign-in page with one sentence and
 * nothing fetched from the token endpoint. The journey that ends in a session needs a register and
 * lives in `playwright.hosted-db.config.ts`, outside the gate.
 */

// Its own ports, so it never attaches to the operator suite's servers or a dev server.
const API_PORT = 4200;
const WEB_PORT = 3200;
const GOOGLE_PORT = 3399;
const HOST = "127.0.0.1";
const isCI = process.env["CI"] === "true";

const { privateKey } = generateKeyPairSync("ed25519");
const OPERATOR = {
  MCPSHIELD_OPERATOR_SESSION_KEY: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  MCPSHIELD_OPERATOR_AUDIENCE: "evorra-control-plane",
  MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "evorra-control-plane",
  MCPSHIELD_OPERATOR_TOTP_KEY: "5f1d3a9c7e204b86a1c0d4f27b839e5610cc47ab92f0e3d58176b4a2c9e0d3f8",
};

const FAKE_GOOGLE = `http://${HOST}:${String(GOOGLE_PORT)}`;
const GOOGLE = { clientId: "e2e-client", clientSecret: "e2e-client-secret-never-in-a-url" };
const HOSTED = {
  AUTH_PUBLIC_SIGNUP: "1",
  GOOGLE_CLIENT_ID: GOOGLE.clientId,
  GOOGLE_CLIENT_SECRET: GOOGLE.clientSecret,
  GOOGLE_REDIRECT_URI: `http://${HOST}:${String(WEB_PORT)}/api/auth/google/callback`,
  GOOGLE_OAUTH_ENDPOINT_OVERRIDE: FAKE_GOOGLE,
};

// The specs read the fake's address and the client's identity from their own process.
Object.assign(process.env, {
  E2E_FAKE_GOOGLE: FAKE_GOOGLE,
  E2E_GOOGLE_CLIENT_ID: GOOGLE.clientId,
  E2E_GOOGLE_CLIENT_SECRET: GOOGLE.clientSecret,
});

export default defineConfig({
  testDir: "./e2e/hosted",
  forbidOnly: isCI,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: `http://${HOST}:${String(WEB_PORT)}`,
    trace: "off",
  },
  projects: [{ name: "hosted", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "node ../api/dist/main.js",
      url: `http://${HOST}:${String(API_PORT)}/health`,
      env: { PORT: String(API_PORT), HOST },
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: "node --experimental-strip-types e2e/fake-google.ts",
      url: `${FAKE_GOOGLE}/healthz`,
      env: {
        FAKE_GOOGLE_PORT: String(GOOGLE_PORT),
        FAKE_GOOGLE_CLIENT_ID: GOOGLE.clientId,
        FAKE_GOOGLE_CLIENT_SECRET: GOOGLE.clientSecret,
      },
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: `next start --hostname ${HOST} --port ${String(WEB_PORT)}`,
      url: `http://${HOST}:${String(WEB_PORT)}`,
      env: { API_URL: `http://${HOST}:${String(API_PORT)}`, ...OPERATOR, ...HOSTED },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
