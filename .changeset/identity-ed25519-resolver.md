---
"@mcpshield/identity": minor
---

Identity and delegation (step 05): Ed25519 identity tokens and the trusted principal resolver that
turns one into the principal the PDP judges. The package was a stub; domain 05 of the 25-domain
registry had no mechanism at all.

- `signToken` / `verifyToken` define `identity-token-v1`: JWT-shaped, deliberately not a JWT. The
  header is one fixed constant and only a byte-for-byte match is accepted, so algorithm confusion
  and the rest of the header surface do not exist. What is signed is a domain prefix plus the
  segments, so the issuer's key cannot be reused to forge an Evidence Passport or the other way
  round. The payload must be canonical, so one set of claims has exactly one token spelling.
  `exp` and `iat` are milliseconds, and there is no clock-skew window.
- `createIdentityPrincipalResolver` refuses token passthrough by binding rather than by convention:
  the token's `aud` must equal this server's configured audience, so a token the bank minted for
  another MCP server is rejected even though its issuer, key and agent are the same. Lifetimes are
  capped at five minutes and delegation at depth two by default.
- The request context has one provenance. `branch` and `dataClass` come from the transport's
  trusted state, `hour` from the resolver's own injected clock plus a fixed offset, and the strict
  schema refuses an `hour` key so the fact cannot have a second source. Only two declared own data
  properties of the transport context are read, so no getter runs and the SDK's own request object
  is left alone.
- `createIdentityResolverFromEnv` validates each variable separately and names only the variable,
  never its value. The environment holds a public key only: identity verifies, it does not sign.
- A verifier must answer with a literal `true`. A review found that accepting any truthy value
  would let a verifier backed by a key service — one that answers with a Promise — pass every
  signature. The verifier and the clock are also captured when the resolver is built, so editing
  the configuration object afterwards cannot change what it decides, and a caller that drops the
  abort signal identifies nobody.
- Every refusal is a fixed code. `ResolvedPrincipal` and `PrincipalResolver` mirror the
  server-factory port and a `Same<>` check proves they are identical, so a drift fails `tsc`;
  wiring the resolver into the factory is a later step.
