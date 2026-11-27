---
"@mcpshield/egress-guard": minor
"@mcpshield/security-ir": patch
---

egress-guard.1: `createEgressGuard(spec)` — a deterministic, deny-by-default decision engine over the
`NetworkPolicySpec` lowered from the Security IR. `check({tool, host, port, protocol})` allows a
connection only when a permit of the tool names that host (by the IR's own literal grammar: exact
DNS name, one-label `*.` wildcard, IPv4, IPv6 compared by groups; no case folding, no cross-kind
match), port and protocol; withheld destinations and unknown tools are denied; invalid specs are
refused at construction (`EgressGuardError`, field name only), invalid requests and internal errors
fail closed; `check` never throws. security-ir re-exports its host grammar (`isValidHost`,
`isLoopbackHost`, `parseIpv6`, the host/port/protocol/zone schemas) and `snapshotPlain`/`isSafeText`
so the guard shares one grammar with IR validation.
