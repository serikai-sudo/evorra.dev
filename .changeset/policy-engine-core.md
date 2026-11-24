---
"@mcpshield/policy-engine": minor
---

Policy Decision Point core on Cedar 4.15.0: `createPolicyEngine()` with `authorize` and `validate`, the v1 authorization model with a typed `buildAuthzSchemaV1()` builder, and an engine-neutral public contract. Deny-by-default and fail-closed on every error, including runtime evaluation errors, unknown or duplicate entities, over-complex policies (`policy_too_complex`, which keeps Cedar's WASM below its stack-overflow trap) and unverifiable backend answers. A trapped backend is never reused.
