import { isSafeText } from "@mcpshield/security-ir";
import type { EnvSource } from "@mcpshield/config/env";
import { z } from "zod";

import {
  createIdentityPrincipalResolver,
  type IdentityResolverConfig,
  RESOLVER_DEFAULTS,
  RESOLVER_LIMITS,
} from "./resolver";
import { createIdentityVerifier } from "./signer";
import type { IdentityEnvErrorCode, PrincipalResolver } from "./types";

/**
 * Configuration of the resolver from the environment. Each variable is validated on its own so
 * that an operator learns which one is wrong, and only ever its name: a code never carries a
 * value, and the parse result's error object is never read beyond whether it succeeded.
 *
 * The audience is a single scalar on purpose. A list would be passthrough by configuration — one
 * server would accept tokens minted for another — so there is no syntax here for more than one,
 * and the wildcard `*` is refused outright.
 */

const KEY_VARIABLE = "MCPSHIELD_IDENTITY_PUBLIC_KEY";
const AUDIENCE_VARIABLE = "MCPSHIELD_IDENTITY_AUDIENCE";
const ISSUERS_VARIABLE = "MCPSHIELD_IDENTITY_TRUSTED_ISSUERS";
const TTL_VARIABLE = "MCPSHIELD_IDENTITY_MAX_TTL_MS";
const DEPTH_VARIABLE = "MCPSHIELD_IDENTITY_MAX_DELEGATION_DEPTH";
const OFFSET_VARIABLE = "MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES";

const MAX_ISSUERS_TEXT = 4_096;

const audienceField = z
  .string()
  .min(1)
  .max(RESOLVER_LIMITS.maxTextLength)
  .refine((value) => isSafeText(value, false) && value !== "*");

const issuersField = z
  .string()
  .min(1)
  .max(MAX_ISSUERS_TEXT)
  .transform((raw) => raw.split(",").map((part) => part.trim()))
  .refine(
    (list) =>
      list.length >= 1 &&
      list.length <= RESOLVER_LIMITS.maxIssuers &&
      list.every(
        (part) =>
          part.length >= 1 &&
          part.length <= RESOLVER_LIMITS.maxTextLength &&
          isSafeText(part, false),
      ),
  );

function intField(min: number, max: number): z.ZodType<number> {
  return z
    .string()
    .regex(/^-?\d{1,9}$/)
    .transform((raw) => Number.parseInt(raw, 10))
    .refine((value) => Number.isSafeInteger(value) && value >= min && value <= max);
}

const ttlField = intField(RESOLVER_LIMITS.minTtlMs, RESOLVER_LIMITS.maxTtlMs);
const depthField = intField(0, RESOLVER_LIMITS.maxDelegationDepth);
const offsetField = intField(
  -RESOLVER_LIMITS.maxHourOffsetMinutes,
  RESOLVER_LIMITS.maxHourOffsetMinutes,
);

/**
 * The declarative contract of the resolver's environment, built from the very field schemas the
 * reader below applies one at a time. Not strict: an environment carries unrelated variables.
 */
export const IdentityResolverEnvSchema = z
  .object({
    [KEY_VARIABLE]: z.string().min(1).max(8_192),
    [AUDIENCE_VARIABLE]: audienceField,
    [ISSUERS_VARIABLE]: issuersField,
    [TTL_VARIABLE]: ttlField.optional(),
    [DEPTH_VARIABLE]: depthField.optional(),
    [OFFSET_VARIABLE]: offsetField.optional(),
  })
  .transform((env) => ({
    publicKey: env[KEY_VARIABLE],
    audience: env[AUDIENCE_VARIABLE],
    trustedIssuers: env[ISSUERS_VARIABLE],
    maxTtlMs: env[TTL_VARIABLE] ?? RESOLVER_DEFAULTS.maxTtlMs,
    maxDelegationDepth: env[DEPTH_VARIABLE] ?? RESOLVER_DEFAULTS.maxDelegationDepth,
    hourOffsetMinutes: env[OFFSET_VARIABLE] ?? RESOLVER_DEFAULTS.hourOffsetMinutes,
  }));

export type IdentityResolverFromEnvResult =
  | { readonly ok: true; readonly resolver: PrincipalResolver }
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
 * Builds the resolver from the environment. Fails closed with a fixed code naming the variable:
 * a server without a bound audience, a trusted issuer or a key does not come up at all.
 */
export function createIdentityResolverFromEnv(source: EnvSource): IdentityResolverFromEnvResult {
  const audience = readRequired(source, AUDIENCE_VARIABLE, audienceField);
  if (audience === "missing") {
    return { ok: false, code: "missing_audience" };
  }
  if (!audience.ok) {
    return { ok: false, code: "invalid_audience" };
  }
  const issuers = readRequired(source, ISSUERS_VARIABLE, issuersField);
  if (issuers === "missing") {
    return { ok: false, code: "missing_trusted_issuers" };
  }
  if (!issuers.ok) {
    return { ok: false, code: "invalid_trusted_issuers" };
  }
  const ttl = readOptional(source, TTL_VARIABLE, ttlField);
  if (!ttl.ok) {
    return { ok: false, code: "invalid_max_ttl_ms" };
  }
  const depth = readOptional(source, DEPTH_VARIABLE, depthField);
  if (!depth.ok) {
    return { ok: false, code: "invalid_max_delegation_depth" };
  }
  const offset = readOptional(source, OFFSET_VARIABLE, offsetField);
  if (!offset.ok) {
    return { ok: false, code: "invalid_hour_offset_minutes" };
  }
  const verifier = createIdentityVerifier(source);
  if (!verifier.ok) {
    return verifier;
  }
  const config: IdentityResolverConfig = {
    verifier: verifier.verifier,
    expectedAudience: audience.value,
    trustedIssuers: issuers.value,
    ...(ttl.value === undefined ? {} : { maxTtlMs: ttl.value }),
    ...(depth.value === undefined ? {} : { maxDelegationDepth: depth.value }),
    ...(offset.value === undefined ? {} : { hourOffsetMinutes: offset.value }),
  };
  return { ok: true, resolver: createIdentityPrincipalResolver(config) };
}
