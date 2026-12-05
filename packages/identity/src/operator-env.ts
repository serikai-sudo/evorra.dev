import { isSafeText } from "@mcpshield/security-ir";
import type { EnvSource } from "@mcpshield/config/env";
import { z } from "zod";

import {
  createOperatorAuthResolver,
  OPERATOR_RESOLVER_DEFAULTS,
  OPERATOR_RESOLVER_LIMITS,
  type OperatorAuthResolver,
  type OperatorResolverConfig,
} from "./operator-resolver";
import {
  createOperatorSecretsPort,
  SECRET_LIMITS,
  type OperatorSecretsPort,
} from "./operator-secrets";
import { createIdentityKeyPairFromKeys } from "./signer";
import type { IdentityEnvErrorCode, IdentitySigner, IdentityVerifier } from "./types";

/**
 * Configuration of the operator contour from the environment, kept apart from the agent
 * resolver's (`./env`) because the two have different keys and different lifetimes.
 *
 * Three keys, three scopes, on purpose:
 *   - `MCPSHIELD_IDENTITY_PUBLIC_KEY` verifies agent tokens the bank's issuer minted;
 *   - `MCPSHIELD_OPERATOR_SESSION_KEY` mints and verifies this control plane's own session
 *     tokens, and nothing else;
 *   - `MCPSHIELD_OPERATOR_TOTP_KEY` wraps TOTP seeds at rest.
 *
 * None of them is the Ed25519 key that signs evidence. A login path runs on every form
 * submission; the key that signs passports, manifests, checkpoints and policy versions must not
 * be reachable from it, because a leak there would discredit the whole evidence base rather than
 * one session.
 *
 * Each variable is validated on its own so an operator learns which one is wrong — and only ever
 * its name. The parse result is read for `success` alone, so no value can escape through an error.
 */

const SESSION_KEY_VARIABLE = "MCPSHIELD_OPERATOR_SESSION_KEY";
const AUDIENCE_VARIABLE = "MCPSHIELD_OPERATOR_AUDIENCE";
const ISSUERS_VARIABLE = "MCPSHIELD_OPERATOR_TRUSTED_ISSUERS";
const TTL_VARIABLE = "MCPSHIELD_OPERATOR_MAX_TTL_MS";
const TOTP_KEY_VARIABLE = "MCPSHIELD_OPERATOR_TOTP_KEY";

const MAX_KEY_TEXT = 8_192;
const MAX_ISSUERS_TEXT = 4_096;

const HEX_KEY = /^[0-9a-fA-F]{64,}$/;
const BASE64_KEY = /^[A-Za-z0-9+/]+={0,2}$/;

const audienceField = z
  .string()
  .min(1)
  .max(OPERATOR_RESOLVER_LIMITS.maxTextLength)
  .refine((value) => isSafeText(value, false) && value !== "*");

const issuersField = z
  .string()
  .min(1)
  .max(MAX_ISSUERS_TEXT)
  .transform((raw) => raw.split(",").map((part) => part.trim()))
  .refine(
    (list) =>
      list.length >= 1 &&
      list.length <= OPERATOR_RESOLVER_LIMITS.maxIssuers &&
      list.every(
        (part) =>
          part.length >= 1 &&
          part.length <= OPERATOR_RESOLVER_LIMITS.maxTextLength &&
          isSafeText(part, false),
      ),
  );

const ttlField = z
  .string()
  .regex(/^\d{1,9}$/)
  .transform((raw) => Number.parseInt(raw, 10))
  .refine(
    (value) =>
      Number.isSafeInteger(value) &&
      value >= OPERATOR_RESOLVER_LIMITS.minTtlMs &&
      value <= OPERATOR_RESOLVER_LIMITS.maxTtlMs,
  );

const sessionKeyField = z.string().min(1).max(MAX_KEY_TEXT);

/** At least 32 bytes of key material, as hex or base64. The bytes never leave this module typed. */
const totpKeyField = z
  .string()
  .min(1)
  .max(MAX_KEY_TEXT)
  .transform((raw) => {
    if (HEX_KEY.test(raw)) {
      return new Uint8Array(Buffer.from(raw, "hex"));
    }
    if (BASE64_KEY.test(raw) && raw.length % 4 === 0) {
      return new Uint8Array(Buffer.from(raw, "base64"));
    }
    return new Uint8Array();
  })
  .refine((bytes) => bytes.length >= SECRET_LIMITS.minWrapKeyBytes);

/**
 * The declarative contract of the operator environment, built from the same field schemas the
 * reader below applies one at a time. Not strict: an environment carries unrelated variables.
 */
export const OperatorEnvSchema = z
  .object({
    [SESSION_KEY_VARIABLE]: sessionKeyField,
    [AUDIENCE_VARIABLE]: audienceField,
    [ISSUERS_VARIABLE]: issuersField,
    [TTL_VARIABLE]: ttlField.optional(),
    [TOTP_KEY_VARIABLE]: totpKeyField,
  })
  .transform((env) => ({
    sessionKey: env[SESSION_KEY_VARIABLE],
    audience: env[AUDIENCE_VARIABLE],
    trustedIssuers: env[ISSUERS_VARIABLE],
    maxTtlMs: env[TTL_VARIABLE] ?? OPERATOR_RESOLVER_DEFAULTS.maxTtlMs,
    secrets: createOperatorSecretsPort(env[TOTP_KEY_VARIABLE]),
  }));

/**
 * Everything the control plane needs for the operator contour. The signer mints session tokens
 * after a successful login; the resolver authenticates them on every later request; `secrets`
 * wraps and unwraps TOTP seeds at rest.
 *
 * `secrets` is a port, not key bytes: a result object carrying a `Uint8Array` discloses the
 * wrapping key to anything that serialises or inspects it, and that key protects every seed in
 * the deployment.
 */
export type OperatorAuthFromEnvResult =
  | {
      readonly ok: true;
      readonly resolver: OperatorAuthResolver;
      readonly signer: IdentitySigner;
      /**
       * The other half of the session key. The resolver is the right check for a session, but a
       * control plane also mints tokens that are deliberately not sessions, such as the one that
       * carries a subject from the password step to the second factor. Verifying those needs the
       * verifier directly, and deriving a second one from the same key would be the same key with
       * one more chance to pair it wrongly.
       */
      readonly verifier: IdentityVerifier;
      readonly secrets: OperatorSecretsPort;
      readonly audience: string;
      readonly issuer: string;
    }
  | { readonly ok: false; readonly code: IdentityEnvErrorCode };

type Read<T> = { readonly ok: true; readonly value: T } | { readonly ok: false };

/** Only `success` is read: the parse error itself is never inspected, so no value can escape. */
function readRequired<T>(
  source: EnvSource,
  variable: string,
  field: z.ZodType<T>,
): Read<T> | "missing" {
  const raw = source[variable];
  if (raw === undefined || raw.trim() === "") {
    return "missing";
  }
  const parsed = field.safeParse(raw);
  return parsed.success ? { ok: true, value: parsed.data } : { ok: false };
}

function readOptional<T>(
  source: EnvSource,
  variable: string,
  field: z.ZodType<T>,
): Read<T | undefined> {
  const raw = source[variable];
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: undefined };
  }
  const parsed = field.safeParse(raw);
  return parsed.success ? { ok: true, value: parsed.data } : { ok: false };
}

/**
 * Builds the operator contour from the environment. Fails closed with a fixed code naming the
 * variable: a control plane without a bound audience, a trusted issuer, a session key or a
 * wrapping key does not come up at all.
 */
export function createOperatorAuthFromEnv(source: EnvSource): OperatorAuthFromEnvResult {
  const audience = readRequired(source, AUDIENCE_VARIABLE, audienceField);
  if (audience === "missing") {
    return { ok: false, code: "missing_operator_audience" };
  }
  if (!audience.ok) {
    return { ok: false, code: "invalid_operator_audience" };
  }
  const issuers = readRequired(source, ISSUERS_VARIABLE, issuersField);
  if (issuers === "missing") {
    return { ok: false, code: "missing_operator_trusted_issuers" };
  }
  if (!issuers.ok) {
    return { ok: false, code: "invalid_operator_trusted_issuers" };
  }
  const ttl = readOptional(source, TTL_VARIABLE, ttlField);
  if (!ttl.ok) {
    return { ok: false, code: "invalid_operator_max_ttl_ms" };
  }
  const totpKey = readRequired(source, TOTP_KEY_VARIABLE, totpKeyField);
  if (totpKey === "missing") {
    return { ok: false, code: "missing_operator_totp_key" };
  }
  if (!totpKey.ok) {
    return { ok: false, code: "invalid_operator_totp_key" };
  }
  const sessionKey = readRequired(source, SESSION_KEY_VARIABLE, sessionKeyField);
  if (sessionKey === "missing" || !sessionKey.ok) {
    return { ok: false, code: "invalid_private_key" };
  }
  const keys = createIdentityKeyPairFromKeys({ privateKey: sessionKey.value });
  if (!keys.ok) {
    return keys;
  }
  // The issuer of a session token is this control plane itself, so it must be one the resolver
  // trusts: the first configured issuer is the one tokens are minted under.
  const issuer = issuers.value[0] ?? "";
  const config: OperatorResolverConfig = {
    verifier: keys.verifier,
    expectedAudience: audience.value,
    trustedIssuers: issuers.value,
    ...(ttl.value === undefined ? {} : { maxTtlMs: ttl.value }),
  };
  return {
    ok: true,
    resolver: createOperatorAuthResolver(config),
    signer: keys.signer,
    verifier: keys.verifier,
    secrets: createOperatorSecretsPort(totpKey.value),
    audience: audience.value,
    issuer,
  };
}
