"use server";

import { hashPassword, signOperatorToken, verifyOperatorToken } from "@mcpshield/identity";
import { randomUUID } from "node:crypto";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { z } from "zod";

import { readDatabaseConfig } from "@/env";
import { getAuthMode } from "@/lib/auth-mode";
import { sharedDatabase } from "@/lib/backend";
import { canonicalSubject } from "@/lib/operator-accounts";
import { decidePassword, decideTotp, type LoginDecision } from "@/lib/operator-login";
import { recordLogin } from "@/lib/operator-audit";
import { getOperatorAuth } from "@/lib/operator-auth";
import { createRateLimiter, LOGIN_LIMIT } from "@/lib/rate-limit";
import { domainAllowed, provisionSelfServiceAccount } from "@/lib/self-service";
import { listWorkspaceAccess } from "@/lib/workspace-access";
import { MFA_COOKIE, SESSION_COOKIE, WORKSPACE_COOKIE } from "@/lib/session";

/**
 * Signing in, in two steps, on top of the operator contour of step 20a.
 *
 * What the caller learns is the same whatever went wrong: an unknown address, a wrong password
 * and a deactivated account all answer with one sentence, and the password path pays a full
 * scrypt either way, so neither the words nor the time say which it was. The audit chain keeps
 * the difference, because the person reading the trail is allowed to know it.
 *
 * The step between the two forms is itself a signed token with `mfaVerified` false. The resolver
 * refuses such a token as a session, so the cookie that carries the subject to the second form
 * cannot be used to skip it, and nobody can write their own.
 */

/** Five minutes is the ceiling for both factors together, not the session. */
const MFA_WINDOW_MS = 120_000;
/** Fifteen minutes, matching the resolver's own default. */
const SESSION_TTL_MS = 900_000;

const credentials = z.object({
  email: z.string().min(1).max(256),
  password: z.string().min(1).max(1024),
});

/** A new password has a floor; an existing one is checked, not judged. */
const signup = z.object({
  email: z.string().min(1).max(256),
  password: z.string().min(12).max(1024),
});

const totpCode = z.object({ code: z.string().regex(/^\d{6}$/) });

export type SignInState =
  | { readonly status: "idle" }
  /** One sentence, the same for every reason a sign in can fail. */
  | { readonly status: "error"; readonly message: string }
  /** The deployment cannot authenticate anyone; a retry would not help. */
  | { readonly status: "misconfigured" };

const REFUSED: SignInState = {
  status: "error",
  message: "Those details did not match. Check them and try again.",
};
const THROTTLED: SignInState = {
  status: "error",
  message: "Too many attempts. Wait a minute and try again.",
};
const UNAVAILABLE: SignInState = {
  status: "error",
  message: "Sign in is unavailable right now.",
};
/** One sentence for a taken address, a domain outside the allowlist and a malformed form alike. */
const CREATE_FAILED: SignInState = {
  status: "error",
  message: "Could not create an account with those details.",
};

const passwordLimiter = createRateLimiter(LOGIN_LIMIT);
const mfaLimiter = createRateLimiter(LOGIN_LIMIT);
const signupLimiter = createRateLimiter(LOGIN_LIMIT);

/**
 * The caller's address, for the counter only. A forwarded header can be set by anyone when no
 * proxy strips it, so this bounds an honest client and is not relied on for anything else.
 */
async function callerKey(): Promise<string> {
  const header = await headers();
  const forwarded = header.get("x-forwarded-for");
  return forwarded?.split(",")[0]?.trim() ?? "local";
}

async function secureCookies(): Promise<boolean> {
  return (await headers()).get("x-forwarded-proto") === "https";
}

type Ready = {
  readonly databaseUrl: string;
  readonly db: ReturnType<typeof sharedDatabase>;
  readonly auth: NonNullable<ReturnType<typeof getOperatorAuth> & { ok: true }>;
};

/** Both halves have to be there: a key with no register, or a register with no key, signs in nobody. */
function ready(): Ready | undefined {
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  if (!auth.ok || database.kind !== "present") {
    return undefined;
  }
  return { db: sharedDatabase(database.value), databaseUrl: database.value, auth };
}

/**
 * Mints the session and sends the person to the console. The tail of every successful sign in —
 * after the second factor, after a password alone for an account that has no second factor, and
 * after a sign up — so the cookie is set in exactly one place and in exactly one way.
 */
async function startSession(context: Ready, sub: string): Promise<SignInState> {
  const now = Date.now();
  const session = signOperatorToken(
    {
      iss: context.auth.issuer,
      sub,
      aud: context.auth.audience,
      iat: now,
      exp: now + SESSION_TTL_MS,
      roles: ["reviewer"],
      mfaVerified: true,
      jti: randomUUID(),
    },
    context.auth.signer,
  );
  if (!session.ok) {
    return UNAVAILABLE;
  }
  const store = await cookies();
  const secure = await secureCookies();
  store.set(SESSION_COOKIE, session.token, {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/",
    maxAge: SESSION_TTL_MS / 1000,
  });
  store.delete(MFA_COOKIE);
  store.delete(WORKSPACE_COOKIE);
  const access = await listWorkspaceAccess(context.db, sub);
  if (access.length > 1) redirect("/signin/workspaces");
  const [workspace] = access;
  if (!workspace) redirect("/signin/organization");
  store.set(WORKSPACE_COOKIE, workspace.workspaceId, {
    httpOnly: true,
    sameSite: "strict",
    secure,
    path: "/",
  });
  redirect("/policies");
}

export async function signInWithPassword(
  _previous: SignInState,
  form: FormData,
): Promise<SignInState> {
  const parsed = credentials.safeParse({
    email: form.get("email"),
    password: form.get("password"),
  });
  if (!parsed.success) {
    return REFUSED;
  }
  const context = ready();
  if (context === undefined) {
    return { status: "misconfigured" };
  }
  const sub = canonicalSubject(parsed.data.email);
  if (sub === undefined) {
    // Not an address this register could ever hold, so there is nothing to look up and no
    // canonical name to put in the trail.
    return REFUSED;
  }
  if (!passwordLimiter.take(await callerKey()).allowed) {
    await recordLogin(context.databaseUrl, sub, "rate_limited");
    return THROTTLED;
  }

  let decision: LoginDecision;
  try {
    decision = await decidePassword(context.db, sub, parsed.data.password);
  } catch {
    return UNAVAILABLE;
  }

  await recordLogin(
    context.databaseUrl,
    sub,
    decision.accepted ? "success" : "invalid_credentials",
  );
  if (!decision.accepted) {
    return REFUSED;
  }
  if (!decision.mfaRequired) {
    // A self-service account of the hosted demo: it holds no seed, so there is no second step
    // to send it to. `mfaVerified` in its token means this deployment's policy for the account
    // is satisfied, which is what the resolver asks. An operator's row never arrives here with
    // the flag off: the register ties it to the presence of a seed and refuses to change either.
    return startSession(context, sub);
  }

  const now = Date.now();
  const pending = signOperatorToken(
    {
      iss: context.auth.issuer,
      sub,
      aud: context.auth.audience,
      iat: now,
      exp: now + MFA_WINDOW_MS,
      roles: ["reviewer"],
      // The whole point of this token: it is not a session, and the resolver says so.
      mfaVerified: false,
      jti: randomUUID(),
    },
    context.auth.signer,
  );
  if (!pending.ok) {
    return UNAVAILABLE;
  }
  const store = await cookies();
  store.set(MFA_COOKIE, pending.token, {
    httpOnly: true,
    sameSite: "strict",
    secure: await secureCookies(),
    path: "/",
    maxAge: MFA_WINDOW_MS / 1000,
  });
  redirect("/signin/totp");
}

export async function verifyMfa(_previous: SignInState, form: FormData): Promise<SignInState> {
  const parsed = totpCode.safeParse({ code: form.get("code") });
  const context = ready();
  if (context === undefined) {
    return { status: "misconfigured" };
  }
  const store = await cookies();
  const pending = store.get(MFA_COOKIE)?.value;
  const claims = verifyOperatorToken(pending, context.auth.verifier, Date.now());
  // A session token presented here is refused too: this step accepts only the pre-MFA form.
  if (!claims.ok || claims.claims.mfaVerified || claims.claims.aud !== context.auth.audience) {
    return REFUSED;
  }
  const sub = claims.claims.sub;

  if (!mfaLimiter.take(await callerKey()).allowed) {
    await recordLogin(context.databaseUrl, sub, "rate_limited");
    return THROTTLED;
  }
  if (!parsed.success) {
    await recordLogin(context.databaseUrl, sub, "invalid_totp");
    return REFUSED;
  }

  let decision;
  try {
    decision = await decideTotp(context.db, context.auth, sub, parsed.data.code, Date.now());
  } catch {
    return UNAVAILABLE;
  }

  await recordLogin(context.databaseUrl, sub, decision.accepted ? "success" : "invalid_totp");
  if (!decision.accepted) {
    return REFUSED;
  }
  return startSession(context, sub);
}

/**
 * Email self-signup, hosted mode only. The account it creates may read and nothing more; the
 * rules — one address, one spelling; never an address the register already holds; only the
 * domains the deployment allows — live in `provisionSelfServiceAccount`, and the form learns one
 * sentence whichever of them refused.
 *
 * Known limitation of this version: the address is not verified by mail. Hosted mode is a demo
 * with `reviewer` as its ceiling; a bank's deployment runs in operator mode and never serves this.
 */
export async function signUpWithEmail(
  _previous: SignInState,
  form: FormData,
): Promise<SignInState> {
  const mode = getAuthMode();
  if (mode.kind !== "hosted") {
    // The form is not rendered in operator mode; a hand-made submission learns nothing.
    return REFUSED;
  }
  const parsed = signup.safeParse({
    email: form.get("email"),
    password: form.get("password"),
  });
  if (!parsed.success) {
    return CREATE_FAILED;
  }
  const context = ready();
  if (context === undefined) {
    return { status: "misconfigured" };
  }
  const sub = canonicalSubject(parsed.data.email);
  if (sub === undefined) {
    return CREATE_FAILED;
  }
  if (!signupLimiter.take(await callerKey()).allowed) {
    await recordLogin(context.databaseUrl, sub, "rate_limited");
    return THROTTLED;
  }
  // Policy before work: an address outside the allowlist is refused before a scrypt is spent on
  // it. The register checks the same rule again before it inserts.
  if (!domainAllowed(sub, mode.allowedDomains)) {
    return CREATE_FAILED;
  }
  const hashed = hashPassword(parsed.data.password);
  if (!hashed.ok) {
    return CREATE_FAILED;
  }
  const account = await provisionSelfServiceAccount(
    context.db,
    { provider: "password", sub, passwordHash: hashed.encoded },
    mode.allowedDomains,
  );
  if (!account.ok) {
    if (account.code === "unavailable") {
      return UNAVAILABLE;
    }
    // A taken address — possibly an operator's. The person learns nothing; the trail does.
    await recordLogin(context.databaseUrl, sub, "invalid_credentials");
    return CREATE_FAILED;
  }
  await recordLogin(context.databaseUrl, sub, "success");
  return startSession(context, sub);
}

/**
 * Ends the session by removing the cookie. No audit record: `audit_events` accepts four operator
 * event types and `operator_logout` is not one of them, and this step may not add a migration.
 * A signed out operator is one whose next request carries no token, which the trail already shows.
 */
export async function signOut(): Promise<void> {
  const store = await cookies();
  store.delete(SESSION_COOKIE);
  store.delete(WORKSPACE_COOKIE);
  store.delete(MFA_COOKIE);
  redirect("/signin");
}
