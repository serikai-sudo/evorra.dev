---
"@mcpshield/policy-compiler": minor
"@mcpshield/policy-engine": minor
---

policy-compiler: verifiable, deterministic compile pipeline. `createPolicyCompiler(model)` validates the untrusted model proposal (plain-data snapshot, zod, vocabulary and consistency checks), renders it deterministically into Cedar and ships it only after `engine.validate`. Deny-by-default; ambiguity yields clarification questions; compile never throws.

policy-engine: `snapshotPlainData` (and the `Snapshot` type) are now part of the public contract, so other packages reuse the same untrusted-input primitive.
