import { verifyPassword, verifyTotp } from "@mcpshield/identity";
import type { Database } from "@mcpshield/db";

import { findOperatorAccount } from "./operator-accounts";
import type { OperatorAuthResult } from "./operator-auth";

/**
 * The two decisions a login makes, with no cookies, no redirect and no framework around them.
 *
 * Separated from the Server Actions so they can be tested against a real register. A decision
 * that only runs inside a form submission is a decision nothing checks, and these two are the
 * most security sensitive code in the console.
 */

export type LoginDecision =
  | {
      readonly accepted: true;
      readonly roles: readonly string[];
      /** Whether a second step follows: false only for the hosted demo's self-service accounts. */
      readonly mfaRequired: boolean;
    }
  | { readonly accepted: false };

const REFUSED: LoginDecision = Object.freeze({ accepted: false });

type Auth = Extract<OperatorAuthResult, { ok: true }>;

/**
 * Checks an address and a password.
 *
 * `verifyPassword` runs whether or not a row was found, because it spends a full scrypt on a
 * missing or malformed record. An unknown address therefore costs the same as a wrong password,
 * and the caller cannot tell them apart by timing any more than by the answer.
 *
 * A deactivated account is refused after the same work, for the same reason.
 */
export async function decidePassword(
  db: Database,
  sub: string,
  password: string,
): Promise<LoginDecision> {
  const account = await findOperatorAccount(db, sub);
  const matches = verifyPassword(password, account?.passwordHash);
  if (!matches || account === undefined || !account.active) {
    return REFUSED;
  }
  return { accepted: true, roles: account.roles, mfaRequired: account.mfaRequired };
}

/**
 * Checks the second factor.
 *
 * The seed is unwrapped with the account's own address as additional data, so a wrapped seed
 * copied from one row into another does not decrypt: whoever can insert a row cannot bring their
 * own authenticator with them.
 *
 * The window is one step either side, which is what RFC 6238 suggests for clock drift. There is
 * no replay check: a code used once can be used again inside its own thirty seconds, and closing
 * that needs somewhere to remember spent codes.
 */
export async function decideTotp(
  db: Database,
  auth: Auth,
  sub: string,
  code: string,
  now: number,
): Promise<LoginDecision> {
  const account = await findOperatorAccount(db, sub);
  if (account === undefined || !account.active) {
    return REFUSED;
  }
  // An account with no seed has no second factor to pass; the only way a pending token names
  // one is a row that changed under it, and the answer to that is a refusal, not a free pass.
  if (account.totpSecret === null) {
    return REFUSED;
  }
  const seed = auth.secrets.unwrap(account.totpSecret, account.sub);
  if (!seed.ok) {
    return REFUSED;
  }
  if (!verifyTotp(seed.secretBase32, code, now, { window: 1 }).valid) {
    return REFUSED;
  }
  return { accepted: true, roles: account.roles, mfaRequired: account.mfaRequired };
}
