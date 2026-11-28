---
"@mcpshield/pep": patch
"@mcpshield/server-factory": patch
"@mcpshield/audit": patch
"@mcpshield/security-ir": patch
---

Domain 15 (resource resilience): the half of it that pep and the server factory enforce.

- `@mcpshield/pep`: `createTokenBucketQuota`, a per-key token bucket with integer nano-token
  arithmetic and an injectable clock; half-open recovery out of `broken` after
  `recoveryCooldownMs`, where the probe is one respawn and the failure budget is not refunded.
- `@mcpshield/server-factory`: separate admission bounds for `tools/call` and `tools/list`
  (`limiters`, defaults 256/1024 and 64/256; the flat fields keep their shared meaning), an
  optional `metrics` sink with four counters, a per-principal quota charged after the resolver and
  before the PDP, and a static `maxRequestBudgetMs` check over the port deadlines.
- `@mcpshield/audit`: `UpstreamErrorCode` gains `resource_exhausted`.
- `@mcpshield/security-ir`: the `resource_resilience_enforced` invariant and the
  `resourceResilience` attestation, which reads domain 15 as `enforced` backed by
  `signed_resilience` — never `proven`.
