import type { IdentitySigner, IdentityVerifier } from "@mcpshield/identity";
import { createHash, timingSafeEqual } from "node:crypto";
import { z } from "zod";

import type { GoogleOAuthConfig } from "./auth-mode";
import { canonicalSubject } from "./operator-accounts";
import { b64url, B64URL_32_BYTES, openEnvelope, sealEnvelope } from "./signed-envelope";

/**
 * "Continue with Google", as an authorization-code flow with PKCE, with every moving part
 * injected: the configuration, the signer and verifier of the operator contour, `fetch`, the clock
 * and the random source. Nothing here reads the environment or the network on its own, so the
 * operator-mode tests can prove the obvious — that none of this ever runs there — by counting
 * calls on a fake `fetch`, and the hosted-mode tests can walk the whole round trip against a stub.
 *
 * Two things are signed rather than trusted. The `state` and the PKCE verifier travel in a
 * cookie, and that cookie is an Ed25519 envelope under the operator session key with its own
 * domain prefix: an unsigned cookie would let whoever can set a cookie on this host (a sibling
 * subdomain, say) fix the `state` and finish a login as someone else — the login CSRF the `state`
 * exists to prevent. And Google's answer is believed only for a verified address, because an
 * unverified one is a claim, not an identity.
 *
 * Every failure is a fixed code. Codes carry no URL, no token, no address and no secret; the
 * caller shows one sentence for all of them.
 */

export const OAUTH_COOKIE = "evorra_oauth";
/** Scoped to the two routes that read it: the rest of the console never sees it. */
export const OAUTH_COOKIE_PATH = "/api/auth/google";
/** How long a person has to come back from Google. */
export const OAUTH_WINDOW_MS = 600_000;
export const TRANSIENT_DOMAIN = "evorra-control-plane/oauth-transient-v1\n";

const SCOPE = "openid email";
const EXCHANGE_TIMEOUT_MS = 10_000;
const MAX_BODY_BYTES = 65_536;
const MAX_CODE_LENGTH = 2048;
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;

export type FetchPort = (input: string, init: RequestInit) => Promise<Response>;

export type GoogleOAuthDeps = {
  readonly config: GoogleOAuthConfig;
  readonly signer: IdentitySigner;
  readonly verifier: IdentityVerifier;
  readonly fetch: FetchPort;
  readonly now: () => number;
  readonly random: (bytes: number) => Uint8Array;
};

/** What the start of the flow needs: no verifier and, pointedly, no `fetch`. */
export type BeginDeps = Pick<GoogleOAuthDeps, "config" | "signer" | "now" | "random">;

export type Transient = {
  readonly state: string;
  readonly verifier: string;
  /** Unix milliseconds. */
  readonly exp: number;
};

const transientSchema = z.strictObject({
  state: z.string().regex(B64URL_32_BYTES),
  verifier: z.string().regex(B64URL_32_BYTES),
  exp: z.int().min(1).max(8_640_000_000_000_000),
});

export function sealTransient(payload: Transient, signer: IdentitySigner): string {
  return sealEnvelope(TRANSIENT_DOMAIN, payload, signer);
}

export type OpenedTransient =
  { readonly ok: true; readonly transient: Transient } | { readonly ok: false };

const NOT_OPEN: OpenedTransient = Object.freeze({ ok: false });

/**
 * The envelope, plus the one thing it leaves to its caller: this cookie is only good inside its
 * window, so an expired one is not open even though it is authentic.
 */
export function openTransient(
  cookie: unknown,
  verifier: IdentityVerifier,
  now: number,
): OpenedTransient {
  const opened = openEnvelope(TRANSIENT_DOMAIN, cookie, verifier, transientSchema);
  if (!opened.ok || opened.payload.exp <= now) {
    return NOT_OPEN;
  }
  return { ok: true, transient: opened.payload };
}

export type Begun =
  | { readonly ok: true; readonly location: string; readonly cookie: string }
  | { readonly ok: false };

/** The redirect to Google and the cookie that must come back with the person. */
export function beginAuthorization(deps: BeginDeps): Begun {
  const state = b64url(deps.random(32));
  const verifier = b64url(deps.random(32));
  if (!B64URL_32_BYTES.test(state) || !B64URL_32_BYTES.test(verifier)) {
    // A random source that returned the wrong amount is not one to build a login on.
    return { ok: false };
  }
  const challenge = b64url(createHash("sha256").update(verifier, "ascii").digest());
  const url = new URL(deps.config.endpoints.authorize);
  url.searchParams.set("client_id", deps.config.clientId);
  url.searchParams.set("redirect_uri", deps.config.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", SCOPE);
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  const cookie = sealTransient({ state, verifier, exp: deps.now() + OAUTH_WINDOW_MS }, deps.signer);
  return Object.freeze({ ok: true, location: url.toString(), cookie });
}

export type CompletionFailure =
  | "no_transient"
  | "bad_transient"
  | "state_mismatch"
  | "invalid_code"
  | "exchange_failed"
  | "userinfo_failed"
  | "email_unverified"
  | "email_not_canonical";

export type Completion =
  | { readonly ok: true; readonly sub: string }
  | { readonly ok: false; readonly code: CompletionFailure };

function failed(code: CompletionFailure): Completion {
  return Object.freeze({ ok: false, code });
}

/** At most 64 KiB, read as it arrives; a longer answer is not one we asked for. */
async function readBounded(response: Response): Promise<string | undefined> {
  const body = response.body;
  if (body === null) {
    return undefined;
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function fetchJson(deps: GoogleOAuthDeps, url: string, init: RequestInit): Promise<unknown> {
  try {
    const response = await deps.fetch(url, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(EXCHANGE_TIMEOUT_MS),
    });
    if (response.status !== 200) {
      return undefined;
    }
    const text = await readBounded(response);
    if (text === undefined) {
      return undefined;
    }
    const value: unknown = JSON.parse(text);
    return value;
  } catch {
    return undefined;
  }
}

const tokenSchema = z.object({ access_token: z.string().min(1).max(4096) });

async function exchange(
  deps: GoogleOAuthDeps,
  code: string,
  verifier: string,
): Promise<string | undefined> {
  const form = new URLSearchParams({
    code,
    client_id: deps.config.clientId,
    client_secret: deps.config.clientSecret,
    redirect_uri: deps.config.redirectUri,
    grant_type: "authorization_code",
    code_verifier: verifier,
  });
  const answer = await fetchJson(deps, deps.config.endpoints.token, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: form.toString(),
  });
  const parsed = tokenSchema.safeParse(answer);
  return parsed.success ? parsed.data.access_token : undefined;
}

const userinfoSchema = z.object({
  email: z.string().min(1).max(320),
  // Read as whatever Google sent, judged below: only the literal `true` counts, and a missing
  // field is "not verified", not "malformed".
  email_verified: z.unknown().optional(),
});

type UserInfo =
  | { readonly ok: true; readonly email: string }
  | { readonly ok: false; readonly code: "userinfo_failed" | "email_unverified" };

async function userinfo(deps: GoogleOAuthDeps, accessToken: string): Promise<UserInfo> {
  const answer = await fetchJson(deps, deps.config.endpoints.userinfo, {
    method: "GET",
    headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" },
  });
  const parsed = userinfoSchema.safeParse(answer);
  if (!parsed.success) {
    return { ok: false, code: "userinfo_failed" };
  }
  // The literal `true`: a string "true", a missing field and a `false` are all unverified.
  if (parsed.data.email_verified !== true) {
    return { ok: false, code: "email_unverified" };
  }
  return { ok: true, email: parsed.data.email };
}

export type CallbackInput = {
  readonly code: unknown;
  readonly state: unknown;
  readonly cookie: string | undefined;
};

/**
 * The callback, from the cookie to a canonical address. The `state` is compared in constant time
 * against the one the cookie carries, and nothing is fetched before that comparison holds.
 */
export async function completeAuthorization(
  deps: GoogleOAuthDeps,
  input: CallbackInput,
): Promise<Completion> {
  if (input.cookie === undefined) {
    return failed("no_transient");
  }
  const opened = openTransient(input.cookie, deps.verifier, deps.now());
  if (!opened.ok) {
    return failed("bad_transient");
  }
  if (
    typeof input.state !== "string" ||
    !B64URL_32_BYTES.test(input.state) ||
    !timingSafeEqual(
      Buffer.from(input.state, "ascii"),
      Buffer.from(opened.transient.state, "ascii"),
    )
  ) {
    return failed("state_mismatch");
  }
  if (
    typeof input.code !== "string" ||
    input.code.length === 0 ||
    input.code.length > MAX_CODE_LENGTH ||
    !PRINTABLE_ASCII.test(input.code)
  ) {
    return failed("invalid_code");
  }
  const accessToken = await exchange(deps, input.code, opened.transient.verifier);
  if (accessToken === undefined) {
    return failed("exchange_failed");
  }
  const info = await userinfo(deps, accessToken);
  if (!info.ok) {
    return failed(info.code);
  }
  const sub = canonicalSubject(info.email);
  if (sub === undefined) {
    return failed("email_not_canonical");
  }
  return Object.freeze({ ok: true, sub });
}

/*
 * Cookie plumbing for route handlers, which work on `Request`/`Response` rather than on
 * `next/headers`. The attributes mirror what the Server Actions set through `cookies()`.
 */

export type CookieAttributes = {
  readonly path: string;
  readonly maxAgeSeconds: number;
  readonly sameSite: "Strict" | "Lax";
  readonly secure: boolean;
};

export function setCookieHeader(name: string, value: string, attributes: CookieAttributes): string {
  return (
    `${name}=${value}; Path=${attributes.path}; Max-Age=${String(attributes.maxAgeSeconds)}; ` +
    `HttpOnly; SameSite=${attributes.sameSite}${attributes.secure ? "; Secure" : ""}`
  );
}

export function clearCookieHeader(name: string, path: string, secure: boolean): string {
  return `${name}=; Path=${path}; Max-Age=0; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

/** The value of one cookie from a `Cookie` header; the first occurrence wins, as browsers send it. */
export function readCookie(header: string | null, name: string): string | undefined {
  if (header === null) {
    return undefined;
  }
  for (const part of header.split(";")) {
    const pair = part.trim();
    const separator = pair.indexOf("=");
    if (separator > 0 && pair.slice(0, separator) === name) {
      return pair.slice(separator + 1);
    }
  }
  return undefined;
}

/** The same rule as `secureCookies()` in the sign-in actions: Secure when a proxy says https. */
export function forwardedHttps(request: Request): boolean {
  return request.headers.get("x-forwarded-proto") === "https";
}

/** The same rule as `callerKey()` in the sign-in actions: for the counter only. */
export function callerKeyOf(request: Request): string {
  const forwarded = request.headers.get("x-forwarded-for");
  return forwarded?.split(",")[0]?.trim() ?? "local";
}
