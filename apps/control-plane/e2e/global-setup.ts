import { createIdentityKeyPairFromKeys, signOperatorToken } from "@mcpshield/identity";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID } from "node:crypto";

/**
 * Mints three operator sessions and saves them as browser state, so the screens behind the login
 * can be tested without a database.
 *
 * Signing in needs `operator_accounts`, a password hash and a TOTP seed. Holding a session does
 * not: it needs a token this deployment's key signed. The config generates that key pair for the
 * run and hands the public half to the server, so the tokens here are as real as ones the login
 * would mint, and nothing is stubbed on the server side.
 *
 * Three roles, because the role gate is the thing being tested, and the hierarchy is flat enough
 * that two would hide a distinction. An admin sees every screen; a reviewer may read and must be
 * refused by every screen that changes the register; and an operator sits between them — they may
 * approve a policy version, which is the heaviest act in the product, and may still not touch the
 * team register, because who holds `admin` is not theirs to change.
 *
 * The sign in flow itself is a separate suite that does need Postgres.
 */

export const STORAGE_STATE = "e2e/.auth/operator.json";
export const REVIEWER_STORAGE_STATE = "e2e/.auth/reviewer.json";
/** Named for the role, because the state above is an admin's despite its file name. */
export const OPERATOR_ROLE_STORAGE_STATE = "e2e/.auth/operator-role.json";

/** The address each session holds, so a spec can assert whose session it is on. */
export const ADMIN_SUB = "e2e.operator@bank.example";
export const REVIEWER_SUB = "e2e.reviewer@bank.example";
export const OPERATOR_ROLE_SUB = "e2e.officer@bank.example";

const TTL_MS = 900_000;

function write(path: string, token: string, expiresAt: number): void {
  const state = {
    cookies: [
      {
        name: "evorra_session",
        value: token,
        domain: "127.0.0.1",
        path: "/",
        expires: Math.floor(expiresAt / 1000),
        httpOnly: true,
        secure: false,
        sameSite: "Strict" as const,
      },
    ],
    origins: [],
  };
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(state), "utf8");
}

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
  for (const [path, sub, role] of [
    [STORAGE_STATE, ADMIN_SUB, "admin"],
    [REVIEWER_STORAGE_STATE, REVIEWER_SUB, "reviewer"],
    [OPERATOR_ROLE_STORAGE_STATE, OPERATOR_ROLE_SUB, "operator"],
  ] as const) {
    const token = signOperatorToken(
      {
        iss: issuer,
        sub,
        aud: audience,
        iat: now,
        exp: now + TTL_MS,
        roles: [role],
        mfaVerified: true,
        jti: randomUUID(),
      },
      keys.signer,
    );
    if (!token.ok) {
      throw new Error(token.code);
    }
    write(path, token.token, now + TTL_MS);
  }
}
