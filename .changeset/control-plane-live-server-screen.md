---
"@mcpshield/control-plane": minor
---

The live server screen reads the running endpoint instead of describing an imaginary one.

It was the last screen in the product that was almost entirely invented: 142 requests a minute, "8%
busier than 15 min ago", 89% allowed of 1,394, a typical 4 ms, seven decisions by "Credit bot" on
behalf of "U. Kaldybek", and two block reasons written by hand. The composition it claimed to
describe has been serving since step 5.0 and nothing read it for a screen.

Now the screen shows the rule the endpoint actually compiles, its policy address, the signed tool
manifest with the executor and the reach of every tool, the four mechanisms that stand behind it
with the domain each one closes, the counters the composition keeps, and the decisions it made,
read from the audit chain.

Opening the screen asks for the endpoint, so it asks for it: the page fires the build and renders
from the free snapshot rather than awaiting a real compiler run, an Ed25519 seal, a Cedar worker and
a Postgres pool. The first view says it is building and claims nothing else; the two-second refresh
that was already there fills it in.

Three of the fixture's numbers turned out to be unobtainable, and the screen says so instead of
approximating them. There is no rate and no trend, because a metrics snapshot carries no timestamps
and one read cannot give a rate. There is no response time, because no audit event carries a
duration. And there is no "blocked" among the counters, because a policy deny is written to the
audit chain and counted in no metric at all: `denyBeforePdp` and `deny` in the factory touch no
recorder, so a tile reading "blocked" from `upstream_outcome_total` would be counting upstream
failures and calling them refusals. Allowed against refused is counted over the decisions that were
read and labelled as that sample, because nothing in `audit_events` is indexed by what the policy
decided and a total would be a sequential scan.

The decisions loader is two index-served reads and no SQL join: the newest `authorize` rows by
sequence, then the sibling rows of those request ids, grouped in TypeScript. It carries what the
chain carries and nothing more — who asked, for whom, which tool, what the policy answered, the
deny code and the policy ids — and it says out loud what the chain does not hold: no display names,
no response times, and not the branch, hour or data class the decision turned on. A call whose rows
a late audit write committed out of order is marked as such, and a call that ran and was then
refused reads as both, because both happened.

Three more things the chain does not say, and the screen now says instead of guessing. A build that
refused is told apart from a build in flight, because the result is kept for the life of the process
and promising an endpoint that is never coming, on every two-second refresh, is the worst kind of
lie a status line can tell; the failure names the step that refused and never the variable at fault.
An uptime is reported only while the endpoint is actually serving, so a worker that went down hours
ago no longer reads "serving for 3 h" beside a pill that says it is not serving. And the four
mechanisms read as configured rather than standing, with the state saying the other half: they are
set once when the endpoint is composed, so a dead worker refuses every call while they are all
still configured.

The decisions read also covers the requests that never reached a decision. A call that failed at
identity, at the PDP itself or on the quota has no `authorize` row at all, only an `upstream_error`,
so a screen reading the chain for `authorize` alone would have answered "no calls yet" while a flood
of forged tokens was filling the log. Those requests are rows of their own now, marked as turned
away before the policy was consulted, and they claim no agent because the chain records none for
them. A row whose payload cannot be read is counted and shown rather than dropped: on an audit
screen a row nobody can read is itself a finding, and swallowing it would shrink the sample the
summary adds up.

`auditHead` loses its fixture too. A fingerprint nobody computed, shown where an operator checks
whether the log was tampered with, is the worst possible place for demo data, so an unconfigured
database now reads unavailable there exactly as it does for the policy register.

The static five-tab bar is gone: it was five spans that could not be clicked. "Pause the endpoint"
and "Rotate the signing key" stay inert and now say why — there is no runtime manager to pause and
no keystore to rotate against.
