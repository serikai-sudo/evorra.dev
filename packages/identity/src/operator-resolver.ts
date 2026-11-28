import { drainThenable, isSafeText } from "@mcpshield/security-ir";
import { z } from "zod";

import {
  type OperatorClaims,
  type OperatorRole,
  satisfiesRole,
  verifyOperatorToken,
} from "./operator-token";
import {
  type IdentityClock,
  IdentityError,
  type IdentityErrorCode,
  type IdentityVerifier,
} from "./types";

/**
 * The operator authorisation resolver: a signed operator token becomes an authenticated operator
 * with roles the control plane can check.
 *
 * Token passthrough is refused by binding, exactly as on the agent path: the token's `aud` must
 * equal this control plane's configured audience, so a token minted for another deployment is
 * rejected though its issuer and key are the same. Lifetimes are short — fifteen minutes by
 * default, three times the agent default because an operator is a human filling in forms, not a
 * machine making one call.
 *
 * **The role is checked last.** Signature, audience, issuer, canonical form and expiry are all
 * settled before `roles` is so much as read, so a forged token that claims `admin` fails as a
 * forgery and never as an insufficient role. `authorize` never throws; only a configuration that
 * cannot bind an audience does, at construction, because such a resolver must not exist.
 */

export const OPERATOR_RESOLVER_DEFAULTS = Object.freeze({
  /** Fifteen minutes: long enough to fill in an approval form, short enough to be stolen in vain. */
  maxTtlMs: 900_000,
} as const);

export const OPERATOR_RESOLVER_LIMITS = Object.freeze({
  maxTextLength: 256,
  maxIssuers: 16,
  minTtlMs: 60_000,
  maxTtlMs: 3_600_000,
} as const);

export type OperatorResolverConfig = {
  readonly verifier: IdentityVerifier;
  /** This control plane. One concrete audience, never a list and never a wildcard. */
  readonly expectedAudience: string;
  readonly trustedIssuers: readonly string[];
  /** `exp - iat` ceiling. Integer, 60000..3600000; default 900000. */
  readonly maxTtlMs?: number;
  /** Unix milliseconds; defaults to `Date.now`. */
  readonly now?: IdentityClock;
};

export type OperatorAuthResult =
  | { readonly ok: true; readonly claims: OperatorClaims }
  | { readonly ok: false; readonly code: IdentityErrorCode };

export type OperatorAuthResolver = {
  /**
   * Authenticates the token and checks the role. `requiredRole` is **not** optional: a route
   * that forgot it would get authentication without authorisation, which is the deny-by-default
   * rule inverted. A route open to any authenticated operator says so with `"any"`.
   *
   * Never throws; every
   * refusal is one fixed code and carries no claim value.
   */
  readonly authorize: (token: unknown, requiredRole: OperatorRole | "any") => OperatorAuthResult;
};

function safeString(max: number): z.ZodType<string> {
  return z
    .string()
    .min(1)
    .max(max)
    .refine((value) => isSafeText(value, false));
}

const CONFIG_KEYS: ReadonlySet<string> = new Set([
  "verifier",
  "expectedAudience",
  "trustedIssuers",
  "maxTtlMs",
  "now",
]);

const scalarsSchema = z.strictObject({
  expectedAudience: safeString(OPERATOR_RESOLVER_LIMITS.maxTextLength).refine(
    (value) => value !== "*",
  ),
  trustedIssuers: z
    .array(safeString(OPERATOR_RESOLVER_LIMITS.maxTextLength))
    .min(1)
    .max(OPERATOR_RESOLVER_LIMITS.maxIssuers),
  maxTtlMs: z
    .int()
    .min(OPERATOR_RESOLVER_LIMITS.minTtlMs)
    .max(OPERATOR_RESOLVER_LIMITS.maxTtlMs)
    .optional(),
});

type Settings = {
  readonly verifier: IdentityVerifier;
  readonly expectedAudience: string;
  readonly trustedIssuers: ReadonlySet<string>;
  readonly maxTtlMs: number;
  readonly now: IdentityClock;
};

function hasMethod(port: unknown, method: string): boolean {
  if (typeof port !== "object" || port === null) {
    return false;
  }
  const candidate: unknown = Reflect.get(port, method);
  return typeof candidate === "function";
}

/**
 * A frozen verifier over the method as it stands at construction. `verifyOperatorToken` accepts
 * only a literal `true`, and this keeps that decision out of reach of a later edit to the
 * caller's object.
 */
function boundVerifier(verifier: object): IdentityVerifier {
  const method = Reflect.get(verifier, "verify") as (
    message: Uint8Array,
    signature: Uint8Array,
  ) => unknown;
  const keyId: unknown = Reflect.get(verifier, "keyId");
  return Object.freeze({
    algorithm: "ed25519" as const,
    keyId: typeof keyId === "string" ? keyId : "",
    verify: (message: Uint8Array, signature: Uint8Array): boolean => {
      const answer: unknown = method.call(verifier, message, signature);
      // A rejected promise nobody observes exits the process: the deny below would become a
      // crash. Only a literal `true` is an acceptance, so the answer is discarded either way.
      drainThenable(answer);
      return answer === true;
    },
  });
}

function boundClock(clock: IdentityClock): IdentityClock {
  return () => clock();
}

function pickOptional(input: object, key: string): Record<string, unknown> {
  const value: unknown = Reflect.get(input, key);
  return value === undefined ? {} : { [key]: value };
}

/**
 * Checked by hand because a verifier and a clock are not plain data: zod for the scalars, method
 * presence for the ports, unknown keys refused. The field name reaches the error, never a value.
 */
function parseSettings(input: unknown): Settings {
  if (typeof input !== "object" || input === null) {
    throw new IdentityError("invalid_config", "config");
  }
  for (const key of Object.keys(input)) {
    if (!CONFIG_KEYS.has(key)) {
      throw new IdentityError("invalid_config", "[key]");
    }
  }
  const verifier: unknown = Reflect.get(input, "verifier");
  if (typeof verifier !== "object" || verifier === null || !hasMethod(verifier, "verify")) {
    throw new IdentityError("invalid_config", "verifier");
  }
  const now: unknown = Reflect.get(input, "now");
  if (now !== undefined && typeof now !== "function") {
    throw new IdentityError("invalid_config", "now");
  }
  const expectedAudience: unknown = Reflect.get(input, "expectedAudience");
  const trustedIssuers: unknown = Reflect.get(input, "trustedIssuers");
  const scalars = scalarsSchema.safeParse({
    expectedAudience,
    trustedIssuers,
    ...pickOptional(input, "maxTtlMs"),
  });
  if (!scalars.success) {
    const issue = scalars.error.issues[0];
    const field = issue?.path[0];
    throw new IdentityError(
      "invalid_config",
      typeof field === "string" && CONFIG_KEYS.has(field) ? field : "config",
    );
  }
  return {
    verifier: boundVerifier(verifier),
    expectedAudience: scalars.data.expectedAudience,
    trustedIssuers: new Set(scalars.data.trustedIssuers),
    maxTtlMs: scalars.data.maxTtlMs ?? OPERATOR_RESOLVER_DEFAULTS.maxTtlMs,
    now: typeof now === "function" ? boundClock(now as IdentityClock) : (): number => Date.now(),
  };
}

/** Throws `IdentityError("invalid_config", <field>)` synchronously on a malformed config. */
export function createOperatorAuthResolver(config: OperatorResolverConfig): OperatorAuthResolver {
  const settings = parseSettings(config);

  const authorize = (token: unknown, requiredRole: OperatorRole | "any"): OperatorAuthResult => {
    try {
      let instant: unknown;
      try {
        instant = settings.now();
      } catch {
        return { ok: false, code: "resolver_error" };
      }
      if (typeof instant !== "number" || !Number.isSafeInteger(instant) || instant < 0) {
        return { ok: false, code: "invalid_clock" };
      }
      const verified = verifyOperatorToken(token, settings.verifier, instant);
      if (!verified.ok) {
        return verified;
      }
      const { claims } = verified;
      // Binding, not convention: a token minted for another control plane is not a token here.
      if (claims.aud !== settings.expectedAudience) {
        return { ok: false, code: "audience_mismatch" };
      }
      if (!settings.trustedIssuers.has(claims.iss)) {
        return { ok: false, code: "issuer_mismatch" };
      }
      if (claims.exp - claims.iat > settings.maxTtlMs) {
        return { ok: false, code: "invalid_claims" };
      }
      // Every operator action is behind the second factor; a token minted without it is not one.
      if (!claims.mfaVerified) {
        return { ok: false, code: "invalid_claims" };
      }
      // Last, and only now that the token is known to be authentic.
      if (requiredRole !== "any" && !satisfiesRole(claims.roles, requiredRole)) {
        return { ok: false, code: "insufficient_role" };
      }
      return { ok: true, claims };
    } catch {
      return { ok: false, code: "resolver_error" };
    }
  };

  return Object.freeze({ authorize });
}
