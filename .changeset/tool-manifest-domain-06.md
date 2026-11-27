---
"@mcpshield/security-ir": minor
"@mcpshield/evidence": minor
"@mcpshield/server-factory": minor
---

Signed tool manifest enforced at server construction (domain 06).

`buildToolManifest` derives a canonical `tool-manifest-v1` spec from a Security IR and the
operator's upstream bindings: which tools exist, with which arguments, network destinations and
data effects, under which policy (the IR's content address and a SHA-256 of its Cedar bundle), and
which upstream implementation stands behind each one. `@mcpshield/evidence` seals and verifies it
with the Ed25519 key the Evidence Passport uses, separated by its own domain prefix.
`@mcpshield/server-factory` gains optional `manifest`, `manifestVerifier`, `irHash` and
`upstreamBindings`: a manifest that does not bind to the bundle, the tools and the implementations
of that server stops construction with `ServerFactoryError("manifest")` rather than denying calls.

`domainCoverage` and `crossDomainInvariants` accept `options.attestations.toolManifest`; with
`bound` and `verified` both literally `true`, domain 06 reads `enforced` with
`backedBy: ["signed_manifest"]` and the `untrusted_tool_not_executed` invariant reads
`verified_mechanism` instead of `partial_mechanism`. Domain 06 can still never read `proven`.
