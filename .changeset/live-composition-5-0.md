---
"@mcpshield/control-plane": patch
"@mcpshield/security-ir": patch
"@mcpshield/security-gate": patch
---

Step 5.0: the first live policy-enforced MCP server, in the control plane's own process.

Until now the composition existed only inside tests: identity was written and wired to nothing,
the metrics sink had no reader, and no process started the checkpoint writer. `POST /api/mcp` now
resolves the caller with an Ed25519 identity token, judges the call in the worker PDP, appends the
decision to the Postgres hash chain and only then reaches the upstream; `GET /api/metrics` serves
the counters; the checkpoint writer anchors the chain.

- `@mcpshield/control-plane`: `mcp-server.ts` (the composition, a lazy process singleton that
  never rejects and answers with a code), `identity-adapter.ts` (the one seam between the factory's
  SDK context and identity's two cells), `metrics-sink.ts` (counters and Prometheus exposition,
  with label values checked against closed lists), `live-coverage.ts` (attestations for the
  mechanisms actually standing), and the two route handlers. The integration test that needs a live
  Postgres and a built worker is outside the gate, as in `@mcpshield/audit`.
- `@mcpshield/security-ir`: the `identity_integrity` invariant and the `identityIntegrity`
  attestation, which read domain 05 as `enforced` backed by `signed_identity` — never `proven`.
- `@mcpshield/security-gate`: an explicit 60 s test budget, because the gate's runs now share the
  machine with the control plane's Cedar-loading suites.

Domains 05, 06, 15 and 22 are enforced by a running process for the first time. Domain 20 stays
`not_enforced`: the operator contour exists as primitives and is not wired (step 20b).
