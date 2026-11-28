---
"@mcpshield/identity": patch
"@mcpshield/db": patch
"@mcpshield/audit": patch
"@mcpshield/evidence": patch
"@mcpshield/security-ir": patch
"@mcpshield/server-factory": patch
---

Domain 20 (control-plane policy integrity), step 20a: the whole mechanism, no screens. The contour
does not use it yet, so coverage still reads domain 20 as `not_enforced`; step 20b turns it on.

- `@mcpshield/identity`: `operator-token-v1` (own header constant and own signing domain, claims
  with no agent fields), `createOperatorAuthResolver` with audience binding, a 15-minute TTL
  ceiling, mandatory MFA and a role check that runs after the signature; RFC 6238 TOTP with
  constant-time comparison; scrypt password records and AES-256-GCM wrapping of TOTP secrets under
  their own key. Three keys, three scopes: the login path never holds the evidence signing key.
- `@mcpshield/db`: `operator_accounts` and `policy_versions` (migration `0003`), both append-only,
  with four eyes and "signed in full" as CHECK constraints; migration `0004` widens the
  `audit_events` event-type CHECK and makes `tool_name` nullable.
- `@mcpshield/audit`: `OperatorEvent` and `createOperatorAuditWriter` — operator decisions and
  agent calls share one hash chain, one verifier and one set of checkpoints, in the order they
  happened. `AuditEvent` and the factory port are unchanged.
- `@mcpshield/evidence`: `sealPolicyVersion` / `verifyPolicyVersion`, the fourth signed artefact,
  binding the requirement by its digest together with both operators and the compiled bundle.
- `@mcpshield/security-ir`: the `control_plane_integrity` invariant and the
  `controlPlaneIntegrity` attestation, which reads domain 20 as `enforced` backed by
  `signed_governance` — never `proven`.

A security review of this step also found that every signature check in the system refused a
rejected promise from a verifier correctly and then let the rejection go unobserved, which exits
the process: a fail-closed deny became a crash. `drainThenable` now sits in
`@mcpshield/security-ir` and is called at all seven verifier call sites, across the passport, the
tool manifest, the audit checkpoint, the policy version and both token protocols.
