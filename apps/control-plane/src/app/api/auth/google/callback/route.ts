import { signOperatorToken } from "@mcpshield/identity";
import { randomBytes, randomUUID } from "node:crypto";

import { readDatabaseConfig } from "@/env";
import { getAuthMode } from "@/lib/auth-mode";
import { sharedDatabase } from "@/lib/backend";
import {
  callerKeyOf,
  clearCookieHeader,
  completeAuthorization,
  forwardedHttps,
  OAUTH_COOKIE,
  OAUTH_COOKIE_PATH,
  readCookie,
  setCookieHeader,
} from "@/lib/google-oauth";
import { recordLogin } from "@/lib/operator-audit";
import { getOperatorAuth } from "@/lib/operator-auth";
import { createRateLimiter, LOGIN_LIMIT } from "@/lib/rate-limit";
import { provisionSelfServiceAccount } from "@/lib/self-service";
import { listWorkspaceAccess } from "@/lib/workspace-access";
import { WORKSPACE_COOKIE, SESSION_COOKIE } from "@/lib/session";

/**
 * The end of "Continue with Google": the person is back with a `code` and a `state`.
 *
 * In order: the mode and the contour, the rate limit, the signed cookie and the `state`, the
 * exchange with Google (server side, with the client secret and the PKCE verifier), the verified
 * address, the register (insert or read, never update), the session token, the audit record.
 * Every failure on that path ends the same way — the transient cookie is cleared and the person
 * is sent to the sign-in page with one generic flag — so the response does not say which step
 * refused, and no token, address or secret ever appears in a URL, a body or an error.
 *
 * On success the answer is a 200 page that refreshes to the console rather than a 303. The
 * session cookie is SameSite=Strict, and a browser following a redirect chain that Google started
 * would not send a Strict cookie on the next hop; a navigation that our own page initiates is
 * same-site, so the cookie goes with it.
 */

export const dynamic = "force-dynamic";

/** Fifteen minutes, as `verifyMfa` sets it. */
const SESSION_TTL_MS = 900_000;

const FAILED = "/signin?google=failed";

const callbackLimiter = createRateLimiter(LOGIN_LIMIT);

const continueHtml = (home: string): string =>
  '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  `<meta http-equiv="refresh" content="0; url=${home}"><title>Signed in</title></head>` +
  `<body><p>Signed in. <a href="${home}">Continue to the console</a>.</p></body></html>`;

function redirectTo(location: string, setCookie?: string): Response {
  const headers = new Headers({ location, "cache-control": "no-store" });
  if (setCookie !== undefined) {
    headers.append("set-cookie", setCookie);
  }
  return new Response(null, { status: 303, headers });
}

function failed(request: Request): Response {
  return redirectTo(
    FAILED,
    clearCookieHeader(OAUTH_COOKIE, OAUTH_COOKIE_PATH, forwardedHttps(request)),
  );
}

export async function GET(request: Request): Promise<Response> {
  try {
    return await handle(request);
  } catch {
    // Whatever threw, the answer is the same generic one: never a stack, never a 500.
    return failed(request);
  }
}

async function handle(request: Request): Promise<Response> {
  const mode = getAuthMode();
  const auth = getOperatorAuth();
  if (mode.kind !== "hosted" || mode.google === undefined || !auth.ok) {
    return redirectTo("/signin");
  }
  const database = readDatabaseConfig(process.env);
  if (database.kind !== "present") {
    return failed(request);
  }
  const db = sharedDatabase(database.value);
  if (!callbackLimiter.take(callerKeyOf(request)).allowed) {
    // Nobody has been identified yet, so there is no subject to write to the trail.
    return failed(request);
  }

  const url = new URL(request.url);
  const completion = await completeAuthorization(
    {
      config: mode.google,
      signer: auth.signer,
      verifier: auth.verifier,
      fetch: globalThis.fetch,
      now: Date.now,
      random: (bytes) => new Uint8Array(randomBytes(bytes)),
    },
    {
      code: url.searchParams.get("code") ?? undefined,
      state: url.searchParams.get("state") ?? undefined,
      cookie: readCookie(request.headers.get("cookie"), OAUTH_COOKIE),
    },
  );
  if (!completion.ok) {
    return failed(request);
  }

  const account = await provisionSelfServiceAccount(
    db,
    { provider: "google", sub: completion.sub },
    mode.allowedDomains,
  );
  if (!account.ok) {
    if (account.code === "refused") {
      // An operator's address, a deactivated account or a domain outside the allowlist: the
      // person sees the same sentence as for any failure; the trail keeps the attempt.
      await recordLogin(database.value, completion.sub, "invalid_credentials");
    }
    return failed(request);
  }

  const now = Date.now();
  const session = signOperatorToken(
    {
      iss: auth.issuer,
      sub: completion.sub,
      aud: auth.audience,
      iat: now,
      exp: now + SESSION_TTL_MS,
      roles: ["reviewer"],
      // Google's own account security is the factor this deployment accepts for such a row.
      mfaVerified: true,
      jti: randomUUID(),
    },
    auth.signer,
  );
  if (!session.ok) {
    return failed(request);
  }
  await recordLogin(database.value, completion.sub, "success");

  const access = await listWorkspaceAccess(db, completion.sub);
  const home =
    access.length === 0
      ? "/signin/organization"
      : access.length > 1
        ? "/signin/workspaces"
        : "/policies";
  const secure = forwardedHttps(request);
  const headers = new Headers({
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    refresh: `0; url=${home}`,
  });
  headers.append(
    "set-cookie",
    setCookieHeader(SESSION_COOKIE, session.token, {
      path: "/",
      maxAgeSeconds: SESSION_TTL_MS / 1000,
      sameSite: "Strict",
      secure,
    }),
  );
  headers.append("set-cookie", clearCookieHeader(OAUTH_COOKIE, OAUTH_COOKIE_PATH, secure));
  const workspace = access.length === 1 ? access[0] : undefined;
  headers.append(
    "set-cookie",
    workspace
      ? setCookieHeader(WORKSPACE_COOKIE, workspace.workspaceId, {
          path: "/",
          maxAgeSeconds: SESSION_TTL_MS / 1000,
          sameSite: "Strict",
          secure,
        })
      : clearCookieHeader(WORKSPACE_COOKIE, "/", secure),
  );
  return new Response(continueHtml(home), { status: 200, headers });
}

/** The callback is a navigation, never a form. */
function notAllowed(): Response {
  return new Response(null, { status: 405, headers: { allow: "GET" } });
}

export const POST = notAllowed;
export const PUT = notAllowed;
export const PATCH = notAllowed;
export const DELETE = notAllowed;
