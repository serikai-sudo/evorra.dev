---
"@mcpshield/control-plane": minor
---

The agent runtime: a bounded message loop over a second policy-enforced composition.

An inbound message now goes through "a deterministic model proposes an action, the real PDP judges
it, a mock tool runs it, the audit chain records it", with hard bounds. This is the first thing in
the product that acts on its own — until now every decision was initiated by an outside client.

A second composition beside the bank's, not a widening of it. The bank's endpoint, its singleton and
its routes are untouched; what the two share is the Postgres pool and **the same audit chain**, so
one deployment has one tamper-evident log with the agent's calls and the officer's in the order they
happened. The worker PDP, the signed tool manifest and the identity audience are separate: a token
minted for one composition is refused by the other.

The loop's own rules. A denial ends the message and is never retried: re-prompting the model would
let it propose a forbidden action until a budget ran out, and every attempt costs a PDP decision and
a row in the hash chain — rows that serialise on one lock. There are two bounds, a tool budget and a
structural bound on the loop itself, and a deadline over the whole message; `processMessage` never
throws, because a conversation whose agent threw is a conversation nobody is answering.

What the loop cannot decide: its own labels, the branch, the data class, the contact's role, the
hour, or which contact it is acting for. Each is derived by the composition, so a model cannot grant
itself a permit, step around a `forbid` keyed on the data class, or register a lead against another
contact's reference.

No new migrations, no new dependencies and no new package edges. Two constraints the step measured
rather than assumed: `INSERT ... ON CONFLICT` is refused on the append-only tables, so idempotent
seeding uses `INSERT ... SELECT ... WHERE NOT EXISTS`; and the factory's upstream port carries a
call's arguments but not its resolved principal, which is why the contact a tool acts for is
asserted by the composition.
