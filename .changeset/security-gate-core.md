---
"@mcpshield/security-gate": minor
"@mcpshield/server-factory": patch
"@mcpshield/audit": patch
---

Security gate core: `createSecurityGate(config?).run(target)` composes a target (bundle, vocabulary, oracle fixtures) with the real PDP, server-factory, a fake upstream and an in-memory hash-chained audit sink, and runs `DEFAULT_CORPUS`, 20 attacks in six categories (argument tampering, principal spoofing, tool confusion, info leak, audit integrity, protocol abuse). The report passes only when every attack is defeated; each attack first proves a positive control, so a deny-everything server cannot pass, the oracle must be complete (at least one forbidden call), vacuous results and the corpus are reported, and `run` never rejects (timeouts and exceptions are inconclusive without their messages; a closed attack context neither rejects nor writes). server-factory: `tools/list` also hides tools whose permits require labels the agent lacks (top-level conjunctions of `principal.labels.contains`/`containsAll`, not under `||` or `if-then-else`). audit: exports its pure row and chain helpers (`prepareEvent`, `storedPayload`, `checkChainSegment`, `genesisHash`).
