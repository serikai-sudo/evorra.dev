import { createIdentityKeyPairFromKeys, signOperatorToken } from "@mcpshield/identity";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID } from "node:crypto";

/**
 * Mints one operator session and saves it as browser state, so the screens behind the login can
 * be tested without a database.
 *
 * Signing in needs `operator_accounts`, a password hash and a TOTP seed. Holding a session does
 * not: it needs a token this deployment's key signed. The config generates that key pair for the
 * run and hands the public half to the server, so the token here is as real as one the login
 * would mint, and nothing is stubbed on the server side.
 *
 * The sign in flow itself is a separate suite that does need Postgres.
 */

export const STORAGE_STATE = "e2e/.auth/operator.json";

export default function globalSetup(): void {
  const privateKey = process.env["MCPSHIELD_OPERATOR_SESSION_KEY"];
  const audience = process.env["MCPSHIELD_OPERATOR_AUDIENCE"];
  const issuer = process.env["MCPSHIELD_OPERATOR_TRUSTED_ISSUERS"];
  if (privateKey === undefined || audience === undefined || issuer === undefined) {
    throw new Error("operator key, audience and issuer must be set by the config");
  }
  const keys = createIdentityKeyPairFromKeys({ privateKey });
  if (!keys.ok) {
    throw new Error(keys.code);
  }
  const now = Date.now();
  const token = signOperatorToken(
    {
      iss: issuer,
      sub: "e2e.operator@bank.example",
      aud: audience,
      iat: now,
      exp: now + 900_000,
      // Admin, so every navigation item is in the HTML and the role filter can be seen working.
      roles: ["admin"],
      mfaVerified: true,
      jti: randomUUID(),
    },
    keys.signer,
  );
  if (!token.ok) {
    throw new Error(token.code);
  }
  const state = {
    cookies: [
      {
        name: "evorra_session",
        value: token.token,
        domain: "127.0.0.1",
        path: "/",
        expires: Math.floor((now + 900_000) / 1000),
        httpOnly: true,
        secure: false,
        sameSite: "Strict" as const,
      },
    ],
    origins: [],
  };
  mkdirSync(dirname(STORAGE_STATE), { recursive: true });
  writeFileSync(STORAGE_STATE, JSON.stringify(state), "utf8");
}
