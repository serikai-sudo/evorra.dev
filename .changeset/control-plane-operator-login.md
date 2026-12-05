---
"@mcpshield/identity": patch
---

Return the session verifier from `createOperatorAuthFromEnv`.

A control plane mints its own session tokens, so it already held both halves of the key; the
factory kept the verifier to itself. It also mints tokens that are deliberately not sessions, such
as the one that carries a subject from the password step to the second factor, and verifying those
needs the verifier directly. Deriving a second one from the same key would be the same key with
one more chance to pair it wrongly.
