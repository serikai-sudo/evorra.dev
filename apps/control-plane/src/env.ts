import type { EnvSource } from "@mcpshield/config/env";
import { databaseEnvSchema } from "@mcpshield/db";
import {
  OpenAiCompatibleModelEnvSchema,
  type OpenAiCompatibleModelEnv,
} from "@mcpshield/policy-compiler";
import { z } from "zod";

/**
 * An optional backend: `absent` is the explicit demo mode (fixtures, labelled as such);
 * `invalid` fails closed (the feature reports "unavailable", never falls back to fixtures).
 * Values never leave this module in errors.
 */
export type OptionalConfig<T> =
  | { readonly kind: "absent" }
  | { readonly kind: "invalid" }
  | { readonly kind: "present"; readonly value: T };

/** `DATABASE_URL` set: the audit card reads the live hash chain. */
export function readDatabaseConfig(source: EnvSource): OptionalConfig<string> {
  if (source["DATABASE_URL"] === undefined) {
    return { kind: "absent" };
  }
  const parsed = databaseEnvSchema.safeParse({ DATABASE_URL: source["DATABASE_URL"] });
  return parsed.success
    ? { kind: "present", value: parsed.data.DATABASE_URL }
    : { kind: "invalid" };
}

export const MODEL_ENV_KEYS = [
  "MCPSHIELD_MODEL_BASE_URL",
  "MCPSHIELD_MODEL_API_KEY",
  "MCPSHIELD_MODEL_NAME",
  "MCPSHIELD_MODEL_TIMEOUT_MS",
  "MCPSHIELD_MODEL_MAX_RESPONSE_BYTES",
] as const;

/** All or nothing: one `MCPSHIELD_MODEL_*` set means a model is configured and must parse. */
export function readModelConfig(source: EnvSource): OptionalConfig<OpenAiCompatibleModelEnv> {
  if (MODEL_ENV_KEYS.every((key) => source[key] === undefined)) {
    return { kind: "absent" };
  }
  const subset = Object.fromEntries(MODEL_ENV_KEYS.map((key) => [key, source[key]]));
  const parsed = OpenAiCompatibleModelEnvSchema.safeParse(subset);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}

/*
 * Hosted demo sign-in (opt-in). Everything below is read only when `AUTH_PUBLIC_SIGNUP=1`; see
 * `lib/auth-mode.ts` for the rule that turns these readers into a mode. An empty string counts
 * as unset for all of them, so a `.env` copied from the template with blank lines stays in
 * operator mode rather than failing closed for a reason nobody typed.
 */

export const GOOGLE_ENV_KEYS = [
  "GOOGLE_CLIENT_ID",
  "GOOGLE_CLIENT_SECRET",
  "GOOGLE_REDIRECT_URI",
] as const;

export type GoogleOAuthEnv = {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
};

/** The only path the callback is served at; a redirect URI pointing anywhere else is a misconfiguration. */
export const GOOGLE_CALLBACK_PATH = "/api/auth/google/callback";

const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;

function nonEmpty(value: string | undefined): string | undefined {
  return value === undefined || value.trim() === "" ? undefined : value;
}

function parseUrl(value: string): URL | undefined {
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "[::1]";
}

/** No credentials, no query, no fragment: a URL that is only an origin and a path. */
function isBareUrl(url: URL): boolean {
  return url.username === "" && url.password === "" && url.search === "" && url.hash === "";
}

/** `https` anywhere, `http` only on loopback: the rule `MCPSHIELD_MODEL_BASE_URL` follows too. */
function isRedirectUri(value: string): boolean {
  const url = parseUrl(value);
  if (url === undefined || !isBareUrl(url) || url.pathname !== GOOGLE_CALLBACK_PATH) {
    return false;
  }
  return url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHost(url.hostname));
}

const googleEnvSchema = z
  .object({
    GOOGLE_CLIENT_ID: z.string().min(1).max(256).regex(PRINTABLE_ASCII),
    GOOGLE_CLIENT_SECRET: z.string().min(1).max(1024).regex(PRINTABLE_ASCII),
    GOOGLE_REDIRECT_URI: z.string().min(1).max(2048).refine(isRedirectUri),
  })
  .transform((env) => ({
    clientId: env.GOOGLE_CLIENT_ID,
    clientSecret: env.GOOGLE_CLIENT_SECRET,
    redirectUri: env.GOOGLE_REDIRECT_URI,
  }));

/** All or nothing, like the model: one `GOOGLE_*` set means Google is configured and must parse. */
export function readGoogleConfig(source: EnvSource): OptionalConfig<GoogleOAuthEnv> {
  const subset = Object.fromEntries(GOOGLE_ENV_KEYS.map((key) => [key, nonEmpty(source[key])]));
  if (GOOGLE_ENV_KEYS.every((key) => subset[key] === undefined)) {
    return { kind: "absent" };
  }
  const parsed = googleEnvSchema.safeParse(subset);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}

/**
 * Where the three Google endpoints live instead of Google. Loopback only, by construction: the
 * knob exists so a test can stand in for Google on `127.0.0.1`, and a production deployment must
 * not be able to point the token exchange — and with it the client secret — at a third party.
 */
export function readOAuthEndpointOverride(source: EnvSource): OptionalConfig<string> {
  const raw = nonEmpty(source["GOOGLE_OAUTH_ENDPOINT_OVERRIDE"]);
  if (raw === undefined) {
    return { kind: "absent" };
  }
  const url = raw.length <= 2048 ? parseUrl(raw) : undefined;
  if (
    url === undefined ||
    url.protocol !== "http:" ||
    !isLoopbackHost(url.hostname) ||
    url.pathname !== "/" ||
    !isBareUrl(url)
  ) {
    return { kind: "invalid" };
  }
  return { kind: "present", value: url.origin };
}

/** Lower-case registrable names with at least two labels, as `canonicalSubject` would produce. */
const DOMAIN_NAME =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** `AUTH_SIGNUP_ALLOWED_DOMAINS`: comma separated, 1..32 entries; set, it bounds who may self-provision. */
export function readSignupAllowedDomains(source: EnvSource): OptionalConfig<readonly string[]> {
  const raw = nonEmpty(source["AUTH_SIGNUP_ALLOWED_DOMAINS"]);
  if (raw === undefined) {
    return { kind: "absent" };
  }
  if (raw.length > 4096) {
    return { kind: "invalid" };
  }
  const parts = raw.split(",").map((part) => part.trim());
  if (parts.length > 32 || !parts.every((part) => DOMAIN_NAME.test(part))) {
    return { kind: "invalid" };
  }
  return { kind: "present", value: Object.freeze([...new Set(parts)]) };
}

/** Five minutes to thirty days. Below the floor an invitation could lapse before it is read. */
const INVITE_TTL_MIN_MS = 300_000;
const INVITE_TTL_MAX_MS = 2_592_000_000;

const inviteTtlField = z
  .string()
  .regex(/^\d{1,10}$/)
  .transform((raw) => Number.parseInt(raw, 10))
  .refine(
    (value) =>
      Number.isSafeInteger(value) && value >= INVITE_TTL_MIN_MS && value <= INVITE_TTL_MAX_MS,
  );

/**
 * `MCPSHIELD_INVITE_TTL_MS`: how long an unclaimed operator invitation stays claimable.
 *
 * Optional, and `invalid` rather than a fallback: a deployment that meant to shorten the window
 * and mistyped it must not quietly get the seven-day default, because the window is the whole of
 * an unclaimed link's exposure.
 */
export function readInviteTtlMs(source: EnvSource): OptionalConfig<number> {
  const raw = nonEmpty(source["MCPSHIELD_INVITE_TTL_MS"]);
  if (raw === undefined) {
    return { kind: "absent" };
  }
  const parsed = inviteTtlField.safeParse(raw);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}

/** One hour to one year. Below the floor an application could lapse before anybody screens it. */
const APPLICATION_TTL_MIN_MS = 3_600_000;
const APPLICATION_TTL_MAX_MS = 31_536_000_000;

/** Thirty days: long enough for a reviewer to reach an application the policy could not clear. */
export const DEFAULT_APPLICATION_TTL_MS = 2_592_000_000;

const applicationTtlField = z
  .string()
  .regex(/^\d{1,11}$/)
  .transform((raw) => Number.parseInt(raw, 10))
  .refine(
    (value) =>
      Number.isSafeInteger(value) &&
      value >= APPLICATION_TTL_MIN_MS &&
      value <= APPLICATION_TTL_MAX_MS,
  );

/**
 * `MCPSHIELD_APPLICATION_TTL_MS`: how long a public application stays undecided before it lapses.
 *
 * `absent` when unset, and the caller takes `DEFAULT_APPLICATION_TTL_MS`. Set but unreadable is
 * `invalid`, not the default: a deployment that meant to shorten the window and mistyped it must
 * not quietly get thirty days.
 */
export function readApplicationTtlMs(source: EnvSource): OptionalConfig<number> {
  const raw = nonEmpty(source["MCPSHIELD_APPLICATION_TTL_MS"]);
  if (raw === undefined) {
    return { kind: "absent" };
  }
  const parsed = applicationTtlField.safeParse(raw);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}

/** One hour to ninety days, measured from the decision that approved the application. */
const FOUNDER_WINDOW_MIN_MS = 3_600_000;
const FOUNDER_WINDOW_MAX_MS = 7_776_000_000;

/** Seven days: the same exposure an unused invitation link has by default. */
export const DEFAULT_FOUNDER_WINDOW_MS = 604_800_000;

const founderWindowField = z
  .string()
  .regex(/^\d{1,10}$/)
  .transform((raw) => Number.parseInt(raw, 10))
  .refine(
    (value) =>
      Number.isSafeInteger(value) &&
      value >= FOUNDER_WINDOW_MIN_MS &&
      value <= FOUNDER_WINDOW_MAX_MS,
  );

/**
 * `MCPSHIELD_FOUNDER_WINDOW_MS`: how long after an approval the status link may seat the first
 * operator of the new workspace. The window is the whole exposure of a link that has become a key,
 * so a value that is set but unreadable is `invalid` and the seat stays shut, never the default.
 */
export function readFounderWindowMs(source: EnvSource): OptionalConfig<number> {
  const raw = nonEmpty(source["MCPSHIELD_FOUNDER_WINDOW_MS"]);
  if (raw === undefined) {
    return { kind: "absent" };
  }
  const parsed = founderWindowField.safeParse(raw);
  return parsed.success ? { kind: "present", value: parsed.data } : { kind: "invalid" };
}

/** The shape `workspaces.id` and every slug of this deployment take. */
const PLATFORM_ID = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * `MCPSHIELD_ADMISSION_PLATFORM_ID`: the `Platform` resource an admission decision is about, and
 * its `deploymentId`. One per deployment.
 *
 * `evorra` when unset, because a single deployment needs no name for itself. Set but unreadable is
 * `invalid`, not the default: a deployment that meant to name itself and mistyped it must not decide
 * admissions as somebody else.
 */
export function readAdmissionPlatformId(source: EnvSource): OptionalConfig<string> {
  const raw = nonEmpty(source["MCPSHIELD_ADMISSION_PLATFORM_ID"]);
  if (raw === undefined) {
    return { kind: "present", value: "evorra" };
  }
  return PLATFORM_ID.test(raw) ? { kind: "present", value: raw } : { kind: "invalid" };
}
