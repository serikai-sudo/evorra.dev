"use server";

import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { readDatabaseConfig } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import type { ClaimRefusal, ClaimState } from "@/lib/claim-view";
import { readOperatorIdentity } from "@/lib/session";
import { claimInvite, workspaceForInvite } from "@/lib/invite-link";
import { getOperatorAuth } from "@/lib/operator-auth";
import { createRateLimiter, LOGIN_LIMIT } from "@/lib/rate-limit";

/**
 * Activating an account from an invitation.
 *
 * This is a POST endpoint with no session in front of it — the visitor has no account yet, which
 * is the point — so everything it is willing to believe comes from the one-time token and the
 * signed envelope the page issued. The register decides the rest: this action checks that the two
 * password boxes agree, assembles the ports and reports the code it was given.
 *
 * Nothing here is logged. The password, the code and the key would all be in the one line.
 */

function refused(code: ClaimRefusal): ClaimState {
  return Object.freeze({ status: "refused", code });
}

/**
 * Bounded because a claim pays a full scrypt before it touches the register, and this form is
 * reachable by anyone holding a link. Guessing the token is not the threat — it is 256 bits of
 * random — but spending the server's time for free is.
 */
const claimLimiter = createRateLimiter(LOGIN_LIMIT);

/**
 * The caller's address, for the counter only; a forwarded header is nobody's identity.
 *
 * `undefined` when the request's own context cannot be read, which the caller treats as a refusal
 * rather than as an unbounded caller — the same fail-closed reading `operatorAdmin` gives a
 * session it cannot read. An account is not created for a request this server cannot see.
 */
async function callerKey(): Promise<string | undefined> {
  try {
    const header = await headers();
    return header.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";
  } catch {
    return undefined;
  }
}

export async function claimAccount(_previous: ClaimState, form: FormData): Promise<ClaimState> {
  const password = form.get("password");
  // Compared first, before the register is touched: the two boxes are this screen's own question,
  // and the writer has no code for them disagreeing.
  if (password !== form.get("confirmPassword")) {
    return refused("password_mismatch");
  }
  const caller = await callerKey();
  if (caller === undefined || !claimLimiter.take(caller).allowed) {
    // Deliberately the register's own sentence: a visitor cannot tell a busy console from an
    // unreachable one, and neither answer created an account.
    return refused("unavailable");
  }
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  if (!auth.ok || database.kind !== "present") {
    return refused("unavailable");
  }
  const workspace = await workspaceForInvite(sharedDatabase(database.value), form.get("token"));
  if (!workspace) return refused("invalid_or_expired");
  const identity = await readOperatorIdentity();
  const outcome = await claimInvite(
    {
      db: sharedDatabase(database.value, workspace),
      ...(identity ? { authenticatedSub: identity.sub } : {}),
      clock: Date.now,
      verifier: auth.verifier,
      secrets: auth.secrets,
    },
    {
      token: form.get("token"),
      password,
      totpCode: form.get("totpCode"),
      envelope: form.get("envelope"),
    },
  );
  if (!outcome.ok) {
    return refused(outcome.code);
  }
  // Outside any try: `redirect` works by throwing. The account exists and the link is spent, so
  // the only thing left is to send them to the door with the credentials they just chose.
  redirect(identity ? "/signin/workspaces" : "/signin?claimed=1");
}
