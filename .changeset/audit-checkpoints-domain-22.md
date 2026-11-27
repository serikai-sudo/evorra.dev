---
"@mcpshield/db": minor
"@mcpshield/audit": minor
"@mcpshield/evidence": minor
"@mcpshield/security-ir": minor
---

Signed checkpoints anchor the audit chain against truncation (domain 22).

A hash chain carries no secret, so anyone who can write to `audit_events` can also rebuild it: a
truncated tail, an emptied table and a wholly recomputed chain all verified as genuine unless the
caller had kept a head of their own. `audit_checkpoints` (migration `0002`, append-only by the same
rules and trigger as `audit_events`) stores that head under the operator's Ed25519 signature:
`(sequenceNumber, hash, recordedAt)` signed over `mcpshield-audit/checkpoint-v1\n` plus the
canonical checkpoint, so the one key that signs passports and tool manifests cannot have a
signature of one presented as another.

`createCheckpointWriter` writes them off the hot path — a checkpoint is due only when **both**
enough events and enough time have passed — refuses to extend a checkpoint its key did not sign,
and never stops its loop on a transient signing failure. `verifyAuditChain` accepts
`expectedCheckpoints` with a `checkpointVerifier` and reports `checkpoint_truncated`,
`checkpoint_mismatch` or `checkpoint_bad_signature`; every report now carries a required
`anchored: boolean`, so `valid: true` can no longer be read as proof without saying whether an
anchor existed. `sealCheckpoint` / `verifyCheckpoint` in `@mcpshield/evidence` are the regulator's
offline side.

`domainCoverage` and `crossDomainInvariants` accept `options.attestations.auditIntegrity`; with
`bound` and `verified` both literally `true`, domain 22 reads `enforced` with
`backedBy: ["signed_checkpoints"]` and the new `audit_trail_integrity` invariant reads
`verified_mechanism`. Each platform invariant now reads only its own attestation key, so an
attestation about tool manifests no longer vouches for the audit trail. Domain 22 can still never
read `proven`.
