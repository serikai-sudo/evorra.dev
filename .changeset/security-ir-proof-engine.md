---
"@mcpshield/security-ir": minor
---

Formal Proof Engine (step 4.3): `proveProperties(ir, properties)` proves named properties of a
Security IR by exhausting the request lattice, which is complete for the IR's predicates, under the
reference semantics `evaluateIR` — no external solver. Properties v1: `forbidden_tool_unreachable`,
`requires_acting_for_user`, `restricted_to_own_branch`, `no_privilege_escalation` (decisions are
monotone in the principal's standing) and `data_class_cannot_egress` (through the flow oracle).
Each is `proven`, `refuted` with the minimal lattice point (or pair) as a literal-free counterexample
(schema indices and lattice coordinates, reproducible from the open lattice), or `undecided` when
the budget is exhausted — never a false `proven`. The `proof-v1` report is deterministic, frozen,
bound to the IR by `irId`, and states its assumptions as fixed codes.
