/**
 * @mcpshield/identity — identity and delegation (domain 05).
 *
 * Ed25519 identity tokens and the trusted principal resolver that turns one into the principal the
 * PDP judges. The resolver binds a token to this very server, so a token the bank minted for
 * another MCP server is refused: passthrough is a binding failure, not a convention. Lifetimes are
 * short, delegation is shallow, and the request context comes from trusted server-side state and
 * the resolver's own clock — never from the token and never from a field the agent controls.
 *
 * Nothing here exports key material, and the environment holds only a public key: identity
 * verifies, it does not sign.
 */
export {
  createIdentityResolverFromEnv,
  IdentityResolverEnvSchema,
  type IdentityResolverFromEnvResult,
} from "./env";
export {
  createIdentityPrincipalResolver,
  type IdentityResolverConfig,
  type IdentityTransportContext,
  RESOLVER_DEFAULTS,
  RESOLVER_LIMITS,
} from "./resolver";
export {
  createIdentitySignerFromKeys,
  createIdentityVerifier,
  createIdentityVerifierFromKeys,
  IdentityVerifierEnvSchema,
} from "./signer";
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
