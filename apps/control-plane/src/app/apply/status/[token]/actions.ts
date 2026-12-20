"use server";

import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { DEFAULT_FOUNDER_WINDOW_MS, readDatabaseConfig, readFounderWindowMs } from "@/env";
import { founderDatabase } from "@/lib/backend";
import { seatFounder } from "@/lib/founder-seat";
import type { FounderRefusal, FounderState } from "@/lib/founder-seat-view";
import { getOperatorAuth } from "@/lib/operator-auth";
import { createRateLimiter, LOGIN_LIMIT } from "@/lib/rate-limit";

/**
 * Seating the first operator of a provisioned workspace from the applicant's status link.
 *
 * A POST endpoint with no session in front of it, like the invitation claim: the visitor has no
 * account yet. Everything it believes comes from the signed status token and the signed enrolment
 * envelope the page issued; the database decides whether the seat is still open. This action
 * compares the two password boxes, bounds the rate, assembles the ports and reports the code.
 *
 * Nothing here is logged. The password, the code and the key would all be in the one line.
 */

function refused(code: FounderRefusal): FounderState {
  return Object.freeze({ status: "refused", code });
}

/** A seat pays a full scrypt before it touches the register, and the form is public. */
const seatLimiter = createRateLimiter(LOGIN_LIMIT);

/** The caller's address, for the counter only. `undefined` when the request cannot be read. */
async function callerKey(): Promise<string | undefined> {
  try {
    const header = await headers();
    return header.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";
  } catch {
    return undefined;
  }
}

export async function seatFounderAction(
  _previous: FounderState,
  form: FormData,
): Promise<FounderState> {
  const password = form.get("password");
  if (password !== form.get("confirmPassword")) {
    return refused("password_mismatch");
  }
  const caller = await callerKey();
  if (caller === undefined || !seatLimiter.take(caller).allowed) {
    return refused("unavailable");
  }
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  const window = readFounderWindowMs(process.env);
  if (!auth.ok || database.kind !== "present" || window.kind === "invalid") {
    return refused("unavailable");
  }
  const outcome = await seatFounder(
    {
      db: founderDatabase(database.value),
      clock: Date.now,
      verifier: auth.verifier,
      secrets: auth.secrets,
      windowMs: window.kind === "present" ? window.value : DEFAULT_FOUNDER_WINDOW_MS,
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
  // Outside any try: `redirect` works by throwing. The account exists and the seat is taken, so
  // the only thing left is the door, with the credentials just chosen.
  redirect("/signin?claimed=1");
}
