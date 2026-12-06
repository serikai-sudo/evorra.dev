/**
 * @mcpshield/identity — identity and delegation (domain 05).
 *
 * Ed25519 identity tokens and the trusted principal resolver that turns one into the principal the
 * PDP judges. The resolver binds a token to this very server, so a token the bank minted for
 * another MCP server is refused: passthrough is a binding failure, not a convention. Lifetimes are
 * short, delegation is shallow, and the request context comes from trusted server-side state and
 * the resolver's own clock — never from the token and never from a field the agent controls.
 *
 * Nothing here exports key material, and the agent environment holds only a public key: on the
 * agent path identity verifies, it does not sign.
 *
 * Step 20a adds the operator contour of domain 20, deliberately a separate protocol: its own
 * token with its own header constant and signing domain, its own resolver with role checks, TOTP
 * as the second factor, and the secret handling for operator records. No code maps an operator's
 * `sub` onto the `agent.id` the PDP judges, and the operator session key, the TOTP wrapping key
 * and the evidence signing key are three different keys with three different scopes.
 */
export {
  createIdentityResolverFromEnv,
  IdentityResolverEnvSchema,
  type IdentityResolverFromEnvResult,
} from "./env";
export {
  createOperatorAuthFromEnv,
  OperatorEnvSchema,
  type OperatorAuthFromEnvResult,
} from "./operator-env";
export {
  createOperatorAuthResolver,
  OPERATOR_RESOLVER_DEFAULTS,
  OPERATOR_RESOLVER_LIMITS,
  type OperatorAuthResolver,
  type OperatorAuthResult,
  type OperatorResolverConfig,
} from "./operator-resolver";
export {
  generateTotpSecret,
  hashPassword,
  type OperatorSecretErrorCode,
  type OperatorSecretsPort,
  type PasswordHashResult,
  SCRYPT_DEFAULTS,
  type ScryptParams,
  SECRET_LIMITS,
  TOTP_WRAP_DOMAIN,
  unwrapTotpSecret,
  type UnwrapResult,
  verifyPassword,
  type WrapResult,
  wrapTotpSecret,
} from "./operator-secrets";
export {
  OPERATOR_HEADER_SEGMENT,
  OPERATOR_ROLES,
  OPERATOR_SIGNING_DOMAIN,
  OPERATOR_TOKEN_LIMITS,
  OPERATOR_TOKEN_VERSION,
  type OperatorClaims,
  type OperatorClaimsResult,
  type OperatorRole,
  type OperatorTokenResult,
  satisfiesRole,
  signOperatorToken,
  verifyOperatorToken,
} from "./operator-token";
export {
  createIdentityPrincipalResolver,
  type IdentityResolverConfig,
  type IdentityTransportContext,
  RESOLVER_DEFAULTS,
  RESOLVER_LIMITS,
} from "./resolver";
export {
  createIdentityKeyPairFromKeys,
  createIdentitySignerFromKeys,
  createIdentityVerifier,
  createIdentityVerifierFromKeys,
  IdentityVerifierEnvSchema,
} from "./signer";
export {
  decodeBase32,
  TOTP_DEFAULTS,
  TOTP_LIMITS,
  totpEnrollmentUri,
  type TotpOptions,
  type TotpResult,
  verifyTotp,
} from "./totp";
export {
  type ClaimsResult,
  HEADER_SEGMENT,
  IDENTITY_TOKEN_VERSION,
  type IdentityClaims,
  signToken,
  SIGNING_DOMAIN,
  type TokenResult,
  TOKEN_LIMITS,
  verifyToken,
} from "./token";
export {
  type AgentPrincipal,
  IDENTITY_ERROR_CODES,
  type IdentityClock,
  type IdentityEnvErrorCode,
  IdentityError,
  type IdentityErrorCode,
  type IdentityKeyErrorCode,
  type IdentitySigner,
  type IdentitySignerResult,
  type IdentityVerifier,
  type IdentityVerifierResult,
  type PrincipalResolver,
  type RequestContext,
  type ResolvedPrincipal,
  type UserPrincipal,
} from "./types";
