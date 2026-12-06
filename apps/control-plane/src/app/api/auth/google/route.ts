import { randomBytes } from "node:crypto";

import { getAuthMode } from "@/lib/auth-mode";
import {
  beginAuthorization,
  forwardedHttps,
  OAUTH_COOKIE,
  OAUTH_COOKIE_PATH,
  OAUTH_WINDOW_MS,
  setCookieHeader,
} from "@/lib/google-oauth";
import { getOperatorAuth } from "@/lib/operator-auth";

/**
 * The start of "Continue with Google": a signed transient cookie and a redirect to Google.
 *
 * Served only in hosted mode with Google configured. In operator mode — the bank's deployment —
 * this route answers with a redirect to the sign-in page and does nothing else: no cookie, no
 * random, no URL built, and certainly no request to anyone. Rendered per request, because the
 * mode is a property of the running server, not of the build.
 */

export const dynamic = "force-dynamic";

function toSignIn(): Response {
  return new Response(null, {
    status: 303,
    headers: { location: "/signin", "cache-control": "no-store" },
  });
}

export function GET(request: Request): Response {
  const mode = getAuthMode();
  const auth = getOperatorAuth();
  if (mode.kind !== "hosted" || mode.google === undefined || !auth.ok) {
    return toSignIn();
  }
  const begun = beginAuthorization({
    config: mode.google,
    signer: auth.signer,
    now: Date.now,
    random: (bytes) => new Uint8Array(randomBytes(bytes)),
  });
  if (!begun.ok) {
    return toSignIn();
  }
  return new Response(null, {
    status: 302,
    headers: {
      location: begun.location,
      // Lax, not Strict: the person comes back from Google by a cross-site navigation, and a
      // Strict cookie would not be sent with it. Scoped to this path, so nothing else reads it.
      "set-cookie": setCookieHeader(OAUTH_COOKIE, begun.cookie, {
        path: OAUTH_COOKIE_PATH,
        maxAgeSeconds: OAUTH_WINDOW_MS / 1000,
        sameSite: "Lax",
        secure: forwardedHttps(request),
      }),
      "cache-control": "no-store",
    },
  });
}

/** A redirect is fetched, never posted. */
function notAllowed(): Response {
  return new Response(null, { status: 405, headers: { allow: "GET" } });
}

export const POST = notAllowed;
export const PUT = notAllowed;
export const PATCH = notAllowed;
export const DELETE = notAllowed;
