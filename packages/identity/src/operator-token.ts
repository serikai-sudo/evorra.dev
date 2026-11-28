import { canonicalJson, drainThenable, isSafeText, snapshotPlain } from "@mcpshield/security-ir";
import { z } from "zod";

import type { IdentityErrorCode, IdentitySigner, IdentityVerifier } from "./types";

/**
 * The operator token: `base64url(header).base64url(payload).base64url(signature)`.
 *
 * Shaped like the agent token (`./token`) and deliberately a different protocol. The header is
 * its own fixed constant and only a byte-for-byte match is accepted, and what is signed carries
 * its own domain prefix, so neither token can be presented as the other and the issuing key
 * cannot forge an Evidence Passport, a tool manifest, an audit checkpoint or a policy version.
 *
 * The claims are an operator, not an agent: there is no `agentLabels`, no `onBehalfOf`, no
 * `delegationDepth` and no `scopes`, and no code in this package maps `sub` here onto the
 * `agent.id` the PDP judges. What this token carries instead is the operator's identity, the
 * roles the control plane checks, and whether the second factor was actually presented.
 *
 * `verifyOperatorToken` settles what the token alone settles: size, shape, algorithm, signature,
 * claim shape, expiry. Issuer, audience, lifetime and role need configuration and belong to the
 * resolver — on its own this function does not keep a token minted for another server out.
 */

export const OPERATOR_TOKEN_VERSION = "mcpshield-operator-v1";

/** Signed alongside the segments; prefix-free against every other signing domain in the system. */
export const OPERATOR_SIGNING_DOMAIN = "mcpshield-identity/operator-token-v1\n";

/** The control plane's roles, from the weakest to the strongest. Order is the hierarchy. */
export const OPERATOR_ROLES = ["reviewer", "operator", "admin"] as const;

export type OperatorRole = (typeof OPERATOR_ROLES)[number];

export const OPERATOR_TOKEN_LIMITS = Object.freeze({
  maxTokenBytes: 8_192,
  maxTextLength: 256,
  maxRoles: OPERATOR_ROLES.length,
  /** Milliseconds; the largest instant a `Date` represents. */
  maxInstant: 8_640_000_000_000_000,
} as const);

const BASE64_URL_SEGMENT = /^[A-Za-z0-9_-]+$/;
/** One `@`, no whitespace, and a dot in the domain. Deliberately not an RFC 5322 parser. */
const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/**
 * One identity, one spelling. An operator's `sub` must already be lowercase and NFC-composed,
 * because four eyes is decided by comparing two of these strings: `a@bank.example` and
 * `A@bank.example` would otherwise be two accounts for one human, and that human could approve
 * their own policy change. The check rejects a non-canonical spelling rather than folding it, so
 * nothing downstream has to re-derive which form was meant. `operator_accounts` carries the same
 * rule as a CHECK, and the signed policy version applies it to both subjects it names.
 */
export function isCanonicalSubject(value: string): boolean {
  return EMAIL.test(value) && value === value.toLowerCase() && value === value.normalize("NFC");
}
const TEXT = new TextEncoder();

const HEADER = Object.freeze({ alg: "EdDSA", typ: OPERATOR_TOKEN_VERSION } as const);

/** The only header an operator token may carry, already encoded. */
export const OPERATOR_HEADER_SEGMENT = Buffer.from(canonicalJson(HEADER), "utf8").toString(
  "base64url",
);

export type OperatorClaims = {
  readonly iss: string;
  /** The operator's email address; the identity every audit record names. */
  readonly sub: string;
  /** One concrete control plane. A wildcard is refused: it would be passthrough by construction. */
  readonly aud: string;
  /** Unix milliseconds. */
  readonly iat: number;
  readonly exp: number;
  readonly roles: readonly OperatorRole[];
  /** Whether the second factor was presented when this token was minted. */
  readonly mfaVerified: boolean;
  readonly jti: string;
};

export type OperatorTokenResult =
  | { readonly ok: true; readonly token: string }
  | { readonly ok: false; readonly code: IdentityErrorCode };

export type OperatorClaimsResult =
  | { readonly ok: true; readonly claims: OperatorClaims }
  | { readonly ok: false; readonly code: IdentityErrorCode };

function safeString(max: number): z.ZodType<string> {
  return z
    .string()
    .min(1)
    .max(max)
    .refine((value) => isSafeText(value, false));
}

const text = safeString(OPERATOR_TOKEN_LIMITS.maxTextLength);
const instant = z.int().min(1).max(OPERATOR_TOKEN_LIMITS.maxInstant);

const claimsSchema = z
  .strictObject({
    iss: text,
    sub: text.refine(isCanonicalSubject),
    aud: text.refine((value) => value !== "*"),
    iat: instant,
    exp: instant,
    // Roles are a set: a repeated member is a malformed token, not a stronger one.
    roles: z
      .array(z.enum(OPERATOR_ROLES))
      .min(1)
      .max(OPERATOR_TOKEN_LIMITS.maxRoles)
      .refine((values) => new Set(values).size === values.length),
    mfaVerified: z.boolean(),
    jti: text,
  })
  .refine((claims) => claims.exp > claims.iat) satisfies z.ZodType<OperatorClaims>;

function parseClaims(input: unknown): OperatorClaims | undefined {
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return undefined;
  }
  const parsed = claimsSchema.safeParse(snapshot.value);
  return parsed.success ? parsed.data : undefined;
}

function signingInput(header: string, payload: string): Uint8Array {
  return TEXT.encode(`${OPERATOR_SIGNING_DOMAIN}${header}.${payload}`);
}

/**
 * Signs claims into an operator token. Only the control plane that authenticates an operator
 * mints one; everything else verifies. Never throws.
 */
export function signOperatorToken(claims: unknown, signer: IdentitySigner): OperatorTokenResult {
  try {
    const parsed = parseClaims(claims);
    if (parsed === undefined) {
      return { ok: false, code: "invalid_claims" };
    }
    const payload = Buffer.from(canonicalJson(parsed), "utf8").toString("base64url");
    const signature = Buffer.from(
      signer.sign(signingInput(OPERATOR_HEADER_SEGMENT, payload)),
    ).toString("base64url");
    const token = `${OPERATOR_HEADER_SEGMENT}.${payload}.${signature}`;
    if (Buffer.byteLength(token, "utf8") > OPERATOR_TOKEN_LIMITS.maxTokenBytes) {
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
 * Verifies an operator token's size, shape, header, signature, claim shape and expiry against
 * `now` (unix milliseconds). The payload is authenticated **before** it is parsed, so a forged
 * token never has its claims read — in particular its `roles` are never looked at. Never throws.
 */
export function verifyOperatorToken(
  token: unknown,
  verifier: IdentityVerifier,
  now: number,
): OperatorClaimsResult {
  try {
    if (typeof token !== "string") {
      return { ok: false, code: "invalid_format" };
    }
    if (Buffer.byteLength(token, "utf8") > OPERATOR_TOKEN_LIMITS.maxTokenBytes) {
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
    if (header !== OPERATOR_HEADER_SEGMENT) {
      return { ok: false, code: headerFailure(header) };
    }
    const signatureBytes = Buffer.from(signature, "base64url");
    // Canonical encoding both ways: one token spelling per set of claims and per signature.
    if (signatureBytes.toString("base64url") !== signature) {
      return { ok: false, code: "invalid_format" };
    }
    // Only `true` is a verified signature. A verifier backed by a key service could answer with
    // a Promise, which is always truthy; treating truthy as valid would accept every signature.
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

/** True when `held` satisfies `required` under `admin > operator > reviewer`. */
export function satisfiesRole(held: readonly OperatorRole[], required: OperatorRole): boolean {
  const needed = OPERATOR_ROLES.indexOf(required);
  if (needed < 0) {
    return false;
  }
  return held.some((role) => OPERATOR_ROLES.indexOf(role) >= needed);
}
