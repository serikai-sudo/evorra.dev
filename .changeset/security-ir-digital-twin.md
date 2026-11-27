---
"@mcpshield/security-ir": minor
---

Digital Twin (step 4.4): `simulateScenario(ir, scenario)` shows the outcome of one hypothetical
tool call on every layer — policy (`evaluateIR` behind the factory's own order), network (the flow
oracle's `egressSet` plus the network lowering's withheld destinations), data flow (`toolReach`:
the oracle's `flow` for every class and sink through the tool, `other_tool` per receiver;
`scenarioClass`: where this very call's class can go — the admitted destinations' zones and every
invocable receiver) and database (the database lowering projected onto the agent's roles and the
tool's datasets, with the same per-rule enforcement matrix `crossLayerCheck` computes, and
`coarserThanIr` for rules on the tool's datasets the database enforces only partially). A pure, deterministic aggregator of existing
semantics: no new semantics, no new package edges, no external solver. Undecided sources mark their
layer undecided; reports carry only IR-declared identifiers, rule addresses and fixed codes. The
shadow module now exports its record parser and the factory-order `prepareCall` so both tools share
one implementation.
