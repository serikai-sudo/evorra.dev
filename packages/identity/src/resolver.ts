import { type DataClassId, isSafeText, snapshotPlain } from "@mcpshield/security-ir";
import { z } from "zod";

import { verifyToken } from "./token";
import {
  type IdentityClock,
  IdentityError,
  type IdentityVerifier,
  type PrincipalResolver,
  type ResolvedPrincipal,
} from "./types";

/**
 * The trusted principal resolver: a signed identity token plus trusted server-side state become
 * the principal the PDP judges.
 *
 * Token passthrough is refused by binding, not by convention: the token's `aud` must equal this
 * server's configured audience, so a token the bank issued for another MCP server is rejected even
 * though its issuer and its key are the same. Lifetimes are short and delegation is shallow by
 * default, so a long-lived service token does not qualify either.
 *
 * Provenance of the request context is the other half. `branch` and `dataClass` come from the
 * transport's trusted state; `hour` the resolver derives from its own clock, so the fact has one
 * source and the strict schema refuses an `hour` key. Nothing in the context is read from the
 * token, and nothing is read from a field the calling agent controls.
 *
 * Note which branch is which: `user.branch` is the employee's home branch, a signed claim, while
 * `requestContext.branch` is the target branch from the transport. A policy comparing them is
 * comparing an identity fact with a request fact.
 */

export const RESOLVER_DEFAULTS = Object.freeze({
  maxTtlMs: 300_000,
  maxDelegationDepth: 2,
  hourOffsetMinutes: 0,
} as const);

export const RESOLVER_LIMITS = Object.freeze({
  maxTextLength: 256,
  maxIssuers: 16,
  minTtlMs: 1_000,
  maxTtlMs: 3_600_000,
  maxDelegationDepth: 8,
  /** Fourteen hours either side of UTC covers every civil offset in use. */
  maxHourOffsetMinutes: 840,
} as const);

const DATA_CLASSES = [
  "public",
  "internal",
  "pii",
  "banking_secrecy",
] as const satisfies readonly DataClassId[];

export type IdentityResolverConfig = {
  readonly verifier: IdentityVerifier;
  /** This server. One concrete audience, never a list and never a wildcard. */
  readonly expectedAudience: string;
  readonly trustedIssuers: readonly string[];
  /** `exp - iat` ceiling. Integer, 1000..3600000; default 300000. */
  readonly maxTtlMs?: number;
  /** Integer, 0..8; default 2. */
  readonly maxDelegationDepth?: number;
  /** Added to the clock before the hour is taken. Integer, -840..840; default 0. */
  readonly hourOffsetMinutes?: number;
  /** Unix milliseconds; defaults to `Date.now`. */
  readonly now?: IdentityClock;
};

/** What the transport must carry. The outer object is the SDK's own and is not otherwise read. */
export type IdentityTransportContext = {
  readonly token: string;
  readonly requestContext: {
    readonly branch: string;
    readonly dataClass: DataClassId;
  };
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
  "maxDelegationDepth",
  "hourOffsetMinutes",
  "now",
]);

const scalarsSchema = z.strictObject({
  expectedAudience: safeString(RESOLVER_LIMITS.maxTextLength).refine((value) => value !== "*"),
  trustedIssuers: z
    .array(safeString(RESOLVER_LIMITS.maxTextLength))
    .min(1)
    .max(RESOLVER_LIMITS.maxIssuers),
  maxTtlMs: z.int().min(RESOLVER_LIMITS.minTtlMs).max(RESOLVER_LIMITS.maxTtlMs).optional(),
  maxDelegationDepth: z.int().min(0).max(RESOLVER_LIMITS.maxDelegationDepth).optional(),
  hourOffsetMinutes: z
    .int()
    .min(-RESOLVER_LIMITS.maxHourOffsetMinutes)
    .max(RESOLVER_LIMITS.maxHourOffsetMinutes)
    .optional(),
});

const requestContextSchema = z.strictObject({
  branch: safeString(RESOLVER_LIMITS.maxTextLength),
  dataClass: z.enum(DATA_CLASSES),
});

type Settings = {
  readonly verifier: IdentityVerifier;
  readonly expectedAudience: string;
  readonly trustedIssuers: ReadonlySet<string>;
  readonly maxTtlMs: number;
  readonly maxDelegationDepth: number;
  readonly hourOffsetMinutes: number;
  readonly now: IdentityClock;
};

function hasMethod(port: unknown, method: string): boolean {
  if (typeof port !== "object" || port === null) {
    return false;
  }
  const candidate: unknown = Reflect.get(port, method);
  return typeof candidate === "function";
}

/** Own enumerable data property only: no getter runs, no prototype is walked. */
function readOwnData(target: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(target, key);
  return descriptor !== undefined && descriptor.enumerable && "value" in descriptor
    ? descriptor.value
    : undefined;
}

function freezeDeep<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      freezeDeep(Reflect.get(value, key));
    }
  }
  return value;
}

/**
 * Functions are not plain data, so the configuration is checked by hand: zod for the scalars,
 * method presence for the verifier and the clock, unknown keys refused. Throws on a bad
 * configuration — a resolver that cannot bind an audience must not come into existence.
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
    ...pickOptional(input, "maxDelegationDepth"),
    ...pickOptional(input, "hourOffsetMinutes"),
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
    // The method is captured now, not looked up per request: mutating the configuration object
    // after the resolver exists must not change what it decides.
    verifier: boundVerifier(verifier),
    expectedAudience: scalars.data.expectedAudience,
    trustedIssuers: new Set(scalars.data.trustedIssuers),
    maxTtlMs: scalars.data.maxTtlMs ?? RESOLVER_DEFAULTS.maxTtlMs,
    maxDelegationDepth: scalars.data.maxDelegationDepth ?? RESOLVER_DEFAULTS.maxDelegationDepth,
    hourOffsetMinutes: scalars.data.hourOffsetMinutes ?? RESOLVER_DEFAULTS.hourOffsetMinutes,
    now: typeof now === "function" ? boundClock(now as IdentityClock) : (): number => Date.now(),
  };
}

/**
 * A frozen verifier over the method as it stands at construction. `verifyToken` accepts only a
 * literal `true`, and this keeps that decision out of reach of a later edit to the caller's object.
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
    verify: (message: Uint8Array, signature: Uint8Array): boolean =>
      method.call(verifier, message, signature) === true,
  });
}

function boundClock(now: IdentityClock): IdentityClock {
  return (): number => now();
}

/** Keeps an absent optional absent rather than present-and-undefined. */
function pickOptional(input: object, key: string): Record<string, unknown> {
  const value: unknown = Reflect.get(input, key);
  return value === undefined ? {} : { [key]: value };
}

function hourOf(now: number, offsetMinutes: number): number | undefined {
  const shifted = now + offsetMinutes * 60_000;
  if (!Number.isSafeInteger(shifted) || Math.abs(shifted) > 8_640_000_000_000_000) {
    return undefined;
  }
  return new Date(shifted).getUTCHours();
}

function settle(
  settings: Settings,
  transportContext: unknown,
  signal: unknown,
): ResolvedPrincipal | IdentityError {
  // The port always carries a signal; a caller that drops it has not followed the port, and that
  // is not a reason to identify anybody.
  if (!(signal instanceof AbortSignal)) {
    return new IdentityError("resolver_error");
  }
  if (signal.aborted) {
    return new IdentityError("cancelled");
  }
  if (typeof transportContext !== "object" || transportContext === null) {
    return new IdentityError("invalid_transport_context");
  }
  // Two declared cells of the SDK's own context object; everything else there is ignored. The
  // whole object cannot be snapshotted: it carries request objects, signals and methods.
  const token = readOwnData(transportContext, "token");
  const snapshot = snapshotPlain(readOwnData(transportContext, "requestContext"));
  if (!snapshot.ok) {
    return new IdentityError("invalid_transport_context");
  }
  const context = requestContextSchema.safeParse(snapshot.value);
  if (!context.success) {
    return new IdentityError("invalid_transport_context");
  }
  const now = settings.now();
  if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0) {
    return new IdentityError("invalid_clock");
  }
  const hour = hourOf(now, settings.hourOffsetMinutes);
  if (hour === undefined) {
    return new IdentityError("invalid_clock");
  }
  const verified = verifyToken(token, settings.verifier, now);
  if (!verified.ok) {
    return new IdentityError(verified.code);
  }
  const { claims } = verified;
  if (!settings.trustedIssuers.has(claims.iss)) {
    return new IdentityError("issuer_mismatch");
  }
  // The binding that refuses passthrough: a token minted for another server stops here.
  if (claims.aud !== settings.expectedAudience) {
    return new IdentityError("audience_mismatch");
  }
  if (claims.exp - claims.iat > settings.maxTtlMs) {
    return new IdentityError("invalid_claims");
  }
  if (claims.delegationDepth > settings.maxDelegationDepth) {
    return new IdentityError("invalid_claims");
  }
  const principal: ResolvedPrincipal = {
    agent: { id: claims.sub, labels: [...claims.agentLabels] },
    ...(claims.onBehalfOf === undefined
      ? {}
      : {
          user: {
            id: claims.onBehalfOf.userId,
            roles: [...claims.onBehalfOf.roles],
            branch: claims.onBehalfOf.branch,
          },
        }),
    requestContext: { branch: context.data.branch, hour, dataClass: context.data.dataClass },
  };
  return freezeDeep(principal);
}

/**
 * A principal resolver for `createPolicyEnforcedMcpServer`. The configuration is checked when the
 * resolver is built: a bad one throws `IdentityError("invalid_config")` naming the field. After
 * that nothing throws — every refusal is a rejection carrying a fixed code, which the factory
 * treats exactly as it treats a resolver that failed: the request is denied before the PDP.
 */
export function createIdentityPrincipalResolver(config: unknown): PrincipalResolver {
  const settings = parseSettings(config);
  return Object.freeze({
    resolve: (input: {
      readonly transportContext: unknown;
      readonly signal: AbortSignal;
    }): Promise<ResolvedPrincipal> => {
      let outcome: ResolvedPrincipal | IdentityError;
      try {
        outcome = settle(settings, input.transportContext, input.signal);
      } catch {
        outcome = new IdentityError("resolver_error");
      }
      return outcome instanceof IdentityError ? Promise.reject(outcome) : Promise.resolve(outcome);
    },
  });
}
