---
"@mcpshield/evidence": minor
"@mcpshield/audit": minor
"@mcpshield/control-plane": minor
---

Evidence Passport `passport-v2`: one signed file carrying every proof, and checking each of them.

A v2 passport nests the three other signed artefacts this system issues — the tool manifest, the
audit chain's latest checkpoint and a policy-version register entry — alongside the coverage report
for all 25 security domains. `verifyPassport` now recursively verifies each nested signature under
the passport's own key, re-derives the coverage from the recorded IR and the recorded attestations,
and refuses any coverage that calls a domain outside the four formally verifiable layers `proven`.

The attestations that back a domain stop being taken on trust: `toolManifest`, `auditIntegrity` and
`controlPlaneIntegrity` are accepted only when the corresponding signed document is present in the
same file and verifies. `identityIntegrity` and `resourceResilience` have no signed document — they
describe the live request path and configured bounds — so the passport carries them as the
producer's claim and says so, rather than presenting them as checked.

`passport-v1` is unchanged and still verifies; `verifyPassport` dispatches on the exact version
literal, so neither version can be read under the other's rules.

Also: `@mcpshield/audit` exports `readLatestSignedCheckpoint`, and the control plane can build and
export its own live v2 passport (`GET /api/evidence`) from the composition that is actually serving.
