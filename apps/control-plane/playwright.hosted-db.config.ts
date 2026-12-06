import { generateKeyPairSync } from "node:crypto";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { defineConfig, devices } from "@playwright/test";

/**
 * The hosted demo with a register: the journeys that end in a session. Needs a Postgres server
 * with CREATEDB (`pnpm db:up`), so it runs outside the gate, like `test:integration`:
 *
 *   pnpm --filter @mcpshield/control-plane test:e2e:hosted-db
 *
 * The suite creates a throwaway database named after this process, migrates it with the real
 * migrations and seeds one operator with a password and a seed (`e2e/hosted-db/fixture.ts`); the
 * server is pointed at that database here, before it starts. The spec drops the database when it
 * is done.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../.env", import.meta.url));
if (existsSync(ROOT_ENV_FILE)) {
  process.loadEnvFile(ROOT_ENV_FILE);
}
const SERVER_URL = process.env["DATABASE_URL"];
if (SERVER_URL === undefined || SERVER_URL === "") {
  throw new Error(
    "the hosted-db e2e suite needs DATABASE_URL of a server with CREATEDB; run `pnpm db:up` first",
  );
}
// Playwright evaluates this file once in the runner and again in every worker, each with its own
// pid. The name is decided by the first evaluation and inherited by the rest through the
// environment; otherwise the fixture would create one database and the server would query another.
const DATABASE_NAME = process.env["E2E_DATABASE_NAME"] ?? `cp_e2e_hosted_${String(process.pid)}`;
const databaseUrl = new URL(SERVER_URL);
databaseUrl.pathname = `/${DATABASE_NAME}`;

const API_PORT = 4300;
const WEB_PORT = 3300;
const GOOGLE_PORT = 3499;
const HOST = "127.0.0.1";
const isCI = process.env["CI"] === "true";

const { privateKey } = generateKeyPairSync("ed25519");
const OPERATOR = {
  MCPSHIELD_OPERATOR_SESSION_KEY: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  MCPSHIELD_OPERATOR_AUDIENCE: "evorra-control-plane",
  MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "evorra-control-plane",
  // The fixture wraps the seeded operator's TOTP seed under this key, so it is fixed for the run.
  MCPSHIELD_OPERATOR_TOTP_KEY: "9b2e6c41d7f0835a1c4e9d27b6f03a58e1c47d9ab20f6e3c5817d4a2f9c0b3e6",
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

// The fixture and the spec read these from their own process. Set once: a worker's re-evaluation
// must not replace what the runner decided (above all the database name and the session key).
for (const [key, value] of Object.entries({
  ...OPERATOR,
  E2E_SERVER_DATABASE_URL: SERVER_URL,
  E2E_DATABASE_URL: databaseUrl.toString(),
  E2E_DATABASE_NAME: DATABASE_NAME,
  E2E_FAKE_GOOGLE: FAKE_GOOGLE,
  E2E_GOOGLE_CLIENT_ID: GOOGLE.clientId,
})) {
  process.env[key] ??= value;
}

export default defineConfig({
  testDir: "./e2e/hosted-db",
  forbidOnly: isCI,
  retries: 0,
  // One worker: the spec owns the database it creates.
  workers: 1,
  reporter: "list",
  use: {
    baseURL: `http://${HOST}:${String(WEB_PORT)}`,
    trace: "off",
  },
  projects: [{ name: "hosted-db", use: { ...devices["Desktop Chrome"] } }],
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
      env: {
        API_URL: `http://${HOST}:${String(API_PORT)}`,
        DATABASE_URL: databaseUrl.toString(),
        ...OPERATOR,
        ...HOSTED,
        EVORRA_ORGANIZATION_REVIEWERS: "e2e.admin@bank.example",
      },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
