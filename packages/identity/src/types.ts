import type { DataClassId } from "@mcpshield/security-ir";

/**
 * Public contract of the identity package. `AgentPrincipal`, `UserPrincipal`, `RequestContext`,
 * `ResolvedPrincipal` and `PrincipalResolver` mirror the port declared by
 * @mcpshield/server-factory (the consumer owns the port); `contract.test.ts` proves both shapes are
 * identical, so a drift fails `tsc`. The identity package has no runtime dependency on the factory.
 */

// --- Principals (mirror of the server-factory port) ---------------------------------------------

export type AgentPrincipal = { readonly id: string; readonly labels: readonly string[] };

export type UserPrincipal = {
  readonly id: string;
  readonly roles: readonly string[];
  readonly branch: string;
};

/**
 * Becomes `context.*` of the PDP request. `branch` and `dataClass` come from trusted server-side
 * state; `hour` is derived from the resolver's own clock. Nothing here is read from the token or
 * from a field the calling agent controls.
 */
export type RequestContext = {
  readonly branch: string;
  /** Hour of day, 0..23. */
  readonly hour: number;
  readonly dataClass: DataClassId;
};

export type ResolvedPrincipal = {
  readonly agent: AgentPrincipal;
  /** The human on whose behalf the agent acts (`context.onBehalfOf`). */
  readonly user?: UserPrincipal;
  readonly requestContext: RequestContext;
};

export type PrincipalResolver = {
  resolve(input: {
    readonly transportContext: unknown;
    readonly signal: AbortSignal;
  }): Promise<ResolvedPrincipal>;
};

// --- Ports --------------------------------------------------------------------------------------

export type IdentitySigner = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  sign(message: Uint8Array): Uint8Array;
};

export type IdentityVerifier = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  verify(message: Uint8Array, signature: Uint8Array): boolean;
};

/** Unix milliseconds. Injected so that decisions are reproducible and testable. */
export type IdentityClock = () => number;

// --- Failures -----------------------------------------------------------------------------------

/**
 * Every way identity refuses, as one closed set. The first group is decided by `verifyToken` from
 * the token alone; the second needs the resolver's configuration, its clock or its transport.
 * A code never carries a claim value, a key or caller text.
 */
export const IDENTITY_ERROR_CODES = [
  "invalid_format",
  "unsupported_alg",
  "too_large",
  "invalid_claims",
  "bad_signature",
  "expired",
  "signing_failed",
  "issuer_mismatch",
  "audience_mismatch",
  "invalid_transport_context",
  "invalid_clock",
  "cancelled",
  "resolver_error",
  "invalid_config",
  /** The operator is authentic but does not hold the role the action requires. */
  "insufficient_role",
] as const;

export type IdentityErrorCode = (typeof IDENTITY_ERROR_CODES)[number];

/**
 * The rejection a resolver produces. The message is derived from the code alone, so a test can
 * prove that no value ever reaches it; `field` names a configuration field, never its value.
 */
export class IdentityError extends Error {
  public readonly code: IdentityErrorCode;

  public readonly field: string | undefined;

  public constructor(code: IdentityErrorCode, field?: string) {
    super(`identity_denied: ${code}`);
    this.name = "IdentityError";
    this.code = code;
    this.field = field;
  }
}

export type IdentityKeyErrorCode =
  "missing_public_key" | "invalid_public_key" | "invalid_private_key";

export type IdentitySignerResult =
  | { readonly ok: true; readonly signer: IdentitySigner }
  | { readonly ok: false; readonly code: IdentityKeyErrorCode };

export type IdentityVerifierResult =
  | { readonly ok: true; readonly verifier: IdentityVerifier }
  | { readonly ok: false; readonly code: IdentityKeyErrorCode };

export type IdentityEnvErrorCode =
  | IdentityKeyErrorCode
  | "missing_operator_audience"
  | "invalid_operator_audience"
  | "missing_operator_trusted_issuers"
  | "invalid_operator_trusted_issuers"
  | "invalid_operator_max_ttl_ms"
  | "missing_operator_totp_key"
  | "invalid_operator_totp_key"
  | "missing_audience"
  | "invalid_audience"
  | "missing_trusted_issuers"
  | "invalid_trusted_issuers"
  | "invalid_max_ttl_ms"
  | "invalid_max_delegation_depth"
  | "invalid_hour_offset_minutes";
