---
"@mcpshield/control-plane": minor
---

The policy list reads the signed register instead of four hard-coded cards.

Step 20a stored every version of a policy with its requirement, its IR hash, its bundle digest,
its author and its approver. The screen that is supposed to show them was still rendering sample
data, including a count of 14,392 decisions that nothing produced.

It now reads `policy_versions`, and it has no fixture to fall back on. A database that is not
configured, or one that does not answer, gives an unavailable screen: a list of rules the bank
never approved would be worse than an empty one.

A version reads as deployed only when the live server is enforcing that exact IR, and that fact is
read from the composition only if it is already running. Opening a list must not be the thing that
starts a worker thread, so `getLiveServerSnapshot()` answers nothing until the server is up, and
the status pill says "not started" rather than claiming the endpoint is down.

Two states the screen cannot honestly fill are labelled instead of invented. No attack run is
stored anywhere, so the "blocked by gate" status is unreachable and the last-run tile reads "not
recorded".
