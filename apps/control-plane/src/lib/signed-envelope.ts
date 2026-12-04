import type { IdentitySigner, IdentityVerifier } from "@mcpshield/identity";
import { canonicalJson, drainThenable } from "@mcpshield/security-ir";
import type { z } from "zod";

/**
 * A short-lived signed value this console hands to a browser and later takes back.
 *
 * Not a session: the operator token has an audience, an issuer and a resolver that checks all of
 * them. These are the things in between — the state and PKCE verifier carried to Google and back,
 * the enrolment secret carried through a claim — which exist for one round trip and belong to one
 * step of one flow. They are signed with the operator session key under a domain prefix of their
 * own, so a value minted for one step cannot be presented at another.
 *
 * `<base64url(canonicalJson(payload))>.<base64url(signature)>`, the signature over
 * `domain || body`. Five details carry the weight, and they live here once rather than once per
 * flow:
 *
 *  1. the signature is checked **before** the body is parsed, so only our own bytes reach JSON;
 *  2. both segments must be canonical base64url, re-encoding to exactly what arrived, so one
 *     value has one spelling;
 *  3. `canonicalJson(parsed)` must equal the text, so key order and whitespace cannot vary under
 *     a fixed signature;
 *  4. a thenable answer is drained — a verifier backed by a key service may answer with a promise,
 *     and a rejected one nobody observes exits the process, turning a refusal into a crash;
 *  5. only the literal `true` is an answer. Anything else, including a truthy promise, is not.
 *
 * What is deliberately *not* here: expiry, and any binding to the thing the value is about. Those
 * differ per flow and belong to the caller, which knows what it asked for.
 */

/** 32 random bytes in base64url: exactly 43 characters, no padding. */
export const B64URL_32_BYTES = /^[A-Za-z0-9_-]{43}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const SIGNATURE_BYTES = 64;
/** A bound on what is parsed at all. Every envelope in this console is far below it. */
const MAX_ENVELOPE_LENGTH = 1024;

export function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function sealEnvelope(domain: string, payload: unknown, signer: IdentitySigner): string {
  const body = b64url(Buffer.from(canonicalJson(payload), "utf8"));
  const signature = signer.sign(Buffer.from(`${domain}${body}`, "utf8"));
  return `${body}.${b64url(signature)}`;
}

export type OpenedEnvelope<TPayload> =
  { readonly ok: true; readonly payload: TPayload } | { readonly ok: false };

const NOT_OPEN: OpenedEnvelope<never> = Object.freeze({ ok: false });

/** Authenticity and canonical form only. Expiry and binding are the caller's, by design. */
export function openEnvelope<TPayload>(
  domain: string,
  raw: unknown,
  verifier: IdentityVerifier,
  schema: z.ZodType<TPayload>,
): OpenedEnvelope<TPayload> {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_ENVELOPE_LENGTH) {
    return NOT_OPEN;
  }
  const parts = raw.split(".");
  const body = parts[0];
  const signature = parts[1];
  if (
    parts.length !== 2 ||
    body === undefined ||
    signature === undefined ||
    !B64URL.test(body) ||
    !B64URL.test(signature)
  ) {
    return NOT_OPEN;
  }
  const signatureBytes = Buffer.from(signature, "base64url");
  if (signatureBytes.length !== SIGNATURE_BYTES || b64url(signatureBytes) !== signature) {
    return NOT_OPEN;
  }
  let answer: unknown;
  try {
    answer = verifier.verify(Buffer.from(`${domain}${body}`, "utf8"), signatureBytes);
  } catch {
    return NOT_OPEN;
  }
  drainThenable(answer);
  if (answer !== true) {
    return NOT_OPEN;
  }
  const bodyBytes = Buffer.from(body, "base64url");
  if (b64url(bodyBytes) !== body) {
    return NOT_OPEN;
  }
  const text = bodyBytes.toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return NOT_OPEN;
  }
  const checked = schema.safeParse(parsed);
  if (!checked.success || canonicalJson(checked.data) !== text) {
    return NOT_OPEN;
  }
  return { ok: true, payload: checked.data };
}
