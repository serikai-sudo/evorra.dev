import { canonicalJson, drainThenable, isSafeText, snapshotPlain } from "@mcpshield/security-ir";
import { z } from "zod";

import type { IdentityErrorCode, IdentitySigner, IdentityVerifier } from "./types";

/**
 * The identity token: `base64url(header).base64url(payload).base64url(signature)`.
 *
 * JWT-shaped, deliberately not a JWT. The header is one fixed constant, and only a byte-for-byte
 * match is accepted, so algorithm confusion, `crit`, `kid` and the rest of the header surface do
 * not exist here. What is signed is a domain prefix plus the two segments, so the issuer's key
 * cannot be reused to forge an Evidence Passport, or the passport key to forge a token. The
 * payload must be in canonical form, so one set of claims has exactly one token spelling.
 * `exp` and `iat` are unix milliseconds, not the seconds a JWT would carry.
 *
 * `verifyToken` decides everything the token alone settles: size, shape, algorithm, signature,
 * claim shape and expiry. Issuer, audience, lifetime and delegation depth need configuration and
 * belong to the resolver — on its own this function does not keep a token for another server out.
 */

export const IDENTITY_TOKEN_VERSION = "mcpshield-identity-v1";

/** Signed alongside the segments: a key for one protocol cannot sign for another. */
export const SIGNING_DOMAIN = "mcpshield-identity/identity-token-v1\n";

export const TOKEN_LIMITS = Object.freeze({
  /** A token larger than this is refused before it is parsed. */
  maxTokenBytes: 16_384,
  maxScopes: 32,
  maxRoles: 64,
  maxAgentLabels: 64,
  maxTextLength: 256,
  maxDelegationDepth: 8,
  /** Milliseconds; the largest instant a `Date` represents. */
  maxInstant: 8_640_000_000_000_000,
} as const);

const BASE64_URL_SEGMENT = /^[A-Za-z0-9_-]+$/;
const TEXT = new TextEncoder();

const HEADER = Object.freeze({ alg: "EdDSA", typ: IDENTITY_TOKEN_VERSION } as const);

/** The only header an identity token may carry, already encoded. */
export const HEADER_SEGMENT = Buffer.from(canonicalJson(HEADER), "utf8").toString("base64url");

export type IdentityClaims = {
  readonly iss: string;
  /** The agent this token identifies; becomes `agent.id`. */
  readonly sub: string;
  /** One concrete MCP server. A wildcard is refused: it would be passthrough by construction. */
  readonly aud: string;
  /** Unix milliseconds. */
  readonly exp: number;
  readonly iat: number;
  readonly scopes: readonly string[];
  /** The human the agent acts for, with their own home branch. */
  readonly onBehalfOf?: {
    readonly userId: string;
    readonly roles: readonly string[];
    readonly branch: string;
  };
  readonly delegationDepth: number;
  readonly agentLabels: readonly string[];
  readonly jti: string;
};

export type TokenResult =
  | { readonly ok: true; readonly token: string }
  | { readonly ok: false; readonly code: IdentityErrorCode };

export type ClaimsResult =
  | { readonly ok: true; readonly claims: IdentityClaims }
  | { readonly ok: false; readonly code: IdentityErrorCode };

function safeString(max: number): z.ZodType<string> {
  return z
    .string()
    .min(1)
    .max(max)
    .refine((value) => isSafeText(value, false));
}

const text = safeString(TOKEN_LIMITS.maxTextLength);
const instant = z.int().min(1).max(TOKEN_LIMITS.maxInstant);

/** The PDP evaluates labels, roles and scopes as sets, so a repeated member is a malformed one. */
function uniqueText(max: number): z.ZodType<string[]> {
  return z
    .array(text)
    .max(max)
    .refine((values) => new Set(values).size === values.length);
}

const claimsSchema = z
  .strictObject({
    iss: text,
    sub: text,
    aud: text.refine((value) => value !== "*"),
    exp: instant,
    iat: instant,
    scopes: uniqueText(TOKEN_LIMITS.maxScopes),
    onBehalfOf: z
      .strictObject({
        userId: text,
        roles: uniqueText(TOKEN_LIMITS.maxRoles),
        branch: text,
      })
      .exactOptional(),
    delegationDepth: z.int().min(0).max(TOKEN_LIMITS.maxDelegationDepth),
    agentLabels: uniqueText(TOKEN_LIMITS.maxAgentLabels),
    jti: text,
  })
  .refine((claims) => claims.exp > claims.iat) satisfies z.ZodType<IdentityClaims>;

function parseClaims(input: unknown): IdentityClaims | undefined {
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return undefined;
  }
  const parsed = claimsSchema.safeParse(snapshot.value);
  return parsed.success ? parsed.data : undefined;
}

function signingInput(header: string, payload: string): Uint8Array {
  return TEXT.encode(`${SIGNING_DOMAIN}${header}.${payload}`);
}

/**
 * Signs claims into a token. For the issuer and for tests; a server that verifies never signs.
 * Never throws: invalid claims or a signer that fails yield a fixed code.
 */
export function signToken(claims: unknown, signer: IdentitySigner): TokenResult {
  try {
    const parsed = parseClaims(claims);
    if (parsed === undefined) {
      return { ok: false, code: "invalid_claims" };
    }
    const payload = Buffer.from(canonicalJson(parsed), "utf8").toString("base64url");
    const signature = Buffer.from(signer.sign(signingInput(HEADER_SEGMENT, payload))).toString(
      "base64url",
    );
    const token = `${HEADER_SEGMENT}.${payload}.${signature}`;
    if (Buffer.byteLength(token, "utf8") > TOKEN_LIMITS.maxTokenBytes) {
      return { ok: false, code: "too_large" };
    }
    return { ok: true, token };
  } catch {
    return { ok: false, code: "signing_failed" };
  }
}

/** A header that is not the one constant: tell a different algorithm from a malformed segment. */
function headerFailure(segment: string): IdentityErrorCode {
  try {
    const decoded: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    if (typeof decoded !== "object" || decoded === null) {
      return "invalid_format";
    }
    const alg: unknown = Reflect.get(decoded, "alg");
    return typeof alg === "string" && alg !== HEADER.alg ? "unsupported_alg" : "invalid_format";
  } catch {
    return "invalid_format";
  }
}

/**
 * Verifies a token's size, shape, header, signature, claim shape and expiry against `now` (unix
 * milliseconds). The payload is authenticated before it is parsed. Never throws.
 */
export function verifyToken(token: unknown, verifier: IdentityVerifier, now: number): ClaimsResult {
  try {
    if (typeof token !== "string") {
      return { ok: false, code: "invalid_format" };
    }
    if (Buffer.byteLength(token, "utf8") > TOKEN_LIMITS.maxTokenBytes) {
      return { ok: false, code: "too_large" };
    }
    const segments = token.split(".");
    const [header, payload, signature] = segments;
    if (
      segments.length !== 3 ||
      header === undefined ||
      payload === undefined ||
      signature === undefined ||
      !BASE64_URL_SEGMENT.test(header) ||
      !BASE64_URL_SEGMENT.test(payload) ||
      !BASE64_URL_SEGMENT.test(signature)
    ) {
      return { ok: false, code: "invalid_format" };
    }
    if (header !== HEADER_SEGMENT) {
      return { ok: false, code: headerFailure(header) };
    }
    const signatureBytes = Buffer.from(signature, "base64url");
    // Canonical encoding both ways: one token spelling per set of claims and per signature.
    if (signatureBytes.toString("base64url") !== signature) {
      return { ok: false, code: "invalid_format" };
    }
    // Only `true` is a verified signature. A verifier that answers with a Promise, a truthy
    // object or anything else has not verified anything, and an implementation backed by a key
    // service could easily do so; treating truthy as valid would accept every signature.
    let verified: unknown;
    try {
      verified = verifier.verify(signingInput(header, payload), new Uint8Array(signatureBytes));
    } catch {
      return { ok: false, code: "bad_signature" };
    }
    // A rejected promise nobody observes exits the process, which would turn this deny into a
    // crash; the answer is discarded either way, since only a literal `true` is an acceptance.
    drainThenable(verified);
    if (verified !== true) {
      return { ok: false, code: "bad_signature" };
    }
    const payloadBytes = Buffer.from(payload, "base64url");
    if (payloadBytes.toString("base64url") !== payload) {
      return { ok: false, code: "invalid_format" };
    }
    const payloadText = payloadBytes.toString("utf8");
    let decoded: unknown;
    try {
      decoded = JSON.parse(payloadText);
    } catch {
      return { ok: false, code: "invalid_format" };
    }
    const claims = parseClaims(decoded);
    if (claims === undefined) {
      return { ok: false, code: "invalid_claims" };
    }
    if (canonicalJson(claims) !== payloadText) {
      return { ok: false, code: "invalid_format" };
    }
    if (!Number.isSafeInteger(now)) {
      return { ok: false, code: "invalid_clock" };
    }
    if (claims.exp <= now) {
      return { ok: false, code: "expired" };
    }
    // No clock-skew window: a token issued in the future is not yet a token.
    if (claims.iat > now) {
      return { ok: false, code: "invalid_claims" };
    }
    return { ok: true, claims };
  } catch {
    return { ok: false, code: "invalid_format" };
  }
}
