---
"@mcpshield/security-ir": minor
---

Shadow (step 4.5): `shadowReplay(ir, log)` replays recorded tool calls through a policy
observe-only and answers, per call, what the enforcing server would have done — unknown tool and
rejected arguments are denied before the policy, exactly in the factory's order, then
`evaluateIR` decides — with per-call rule addresses and aggregates; `shadowDiff(baseline,
candidate, log)` classifies every recorded call as unchanged, newly denied (what a deployment
breaks) or newly allowed. Malformed records are skipped one by one; reports carry tool ids,
request context, rule ids and codes only — never argument values or names, never principal
details — so they can be signed and shown.
