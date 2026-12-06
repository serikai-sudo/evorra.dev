---
"@mcpshield/control-plane": minor
---

The regulator's report is the passport this deployment signed.

It was the last fixture screen and the one that invented the most: six documents totalling 184 KB, a
zip, a `summary.pdf`, a `verify.sh`, four hard-coded claims, and a terminal transcript in which a
regulator runs `unzip`, `cd`, `bash verify.sh --public-key …` and reads four green check-marks
ending in `REPORT VERIFIED`. None of it existed. The real artefact has existed since step 5.1 —
one signed JSON document carrying the requirement, its IR, the four lowered layers, the cross-layer
report, a real twenty-attack run, the coverage of all 25 domains and the signed documents behind the
attestations it records — and no screen read it.

Now the screen shows that document, and a verification of it that ran for the request. The slab's
lines come from `verifyPassport`, which re-derives the four layers from the policy, re-runs the
cross-layer check and recomputes the coverage, then compares: a recorded layer is never taken on
trust. A document that fails says which part failed, with the verifier's own code and a sentence for
it, because a rejected passport is the most important thing this screen can say.

The four claims are no longer prose. Each is tied to the field of the document that carries it, and
one the document does not carry says so instead of disappearing: a passport built with no signed
checkpoint in hand claims nothing about the chain, and the row reads that way. An absent guarantee
is worth as much to a reader as one that holds.

`DomainTile` finally has a consumer: all 25 domains, in registry order, grouped by priority, with
their `backedBy` codes shown because the codes mean four different things. Four domains are derived
and the verifier re-derives them for itself. Four rest on an attestation this package checked
nothing of, and of those only the tool manifest and the audit checkpoint can have a document in the
file behind them — identity and resource resilience are the producer's word by design. The other
seventeen are enforced by nothing, and say so. Titles are joined from the registry, which the report
does not carry, and the join is guarded by the registry's content address: a report about a
different model of the 25 domains is shown by identifier rather than labelled with words that are
not its.

Two places where a value alone would have been a lie. The deploy gate reads `clear` while
seventeen domains are enforced by nothing, six of them priority A, because it judges only the
derived layers, the two proof invariants and a profile's mandatory requirements — so the verdict is
rendered with that count beside it and the sentence that says what it does and does not mean. And an
invariant's status is never shown without its reason: a `platform` invariant reads `enforced`
whether or not anything attested it, so `control_plane_integrity` reads `enforced` with
`partial_mechanism` while its one domain, 20, reads `not_enforced`. Printing the status by itself
would tell a regulator this control plane is enforced.

A passport is produced on request, and the process keeps it. Nothing cached one before, and a build
runs the real attack corpus, so a screen that produced one on view would have run twenty attacks on
every refresh. Keeping it is also what makes the download honest: `GET /api/evidence` rebuilt from
scratch on every request, so the screen and the file were two different documents with two different
signatures. Both read the same one now, and a second viewer during a build joins it instead of being
told the report is unavailable. Building needs an operator, because it spends seconds of the
deployment's CPU running real attacks; reading, verifying and downloading one does not, and a
reviewer gets the screen without the button.

Three things a verification can say that a file alone cannot, and the screen now says them. A
document the verifier refused carries nothing: every claim beside a REJECTED verdict reads as not
taken on trust, and the header says this check refused it rather than "signed and verified just
now". A line of the slab reads green only when the verifier examined it — after `invalid_passport`,
`verify_error` or `invalid_ir` the run stopped, so the lines past that point say they were not
checked rather than carrying the absence of a failure as a pass. And a document that cannot be
checked here at all, because this process no longer holds the key it was signed with, is not shown:
presenting one without a verification would be asking to be taken on trust, which is the one thing
this screen exists not to do.

A refusal is remembered as the last attempt, never as the state of the deployment. A build can fail
transiently — the gate finds a way through, a checkpoint read times out — and caching that the way a
document is cached would turn one bad minute into a process that refuses for its whole life, where
before this screen existed every request retried. A forced rebuild that fails keeps the document a
regulator is reading, with the failed attempt noted beside it: the alternative is a valid passport
disappearing because someone pressed a button.

The download serves what exists and never produces anything. `/api/evidence` has no authentication
of its own, so a download must not be a way to spend seconds of the deployment's CPU on a real
attack corpus; building is the operator's act, on the screen, where the role is checked.

With the fixture go three component files — `section-heading.tsx`, `top-bar.tsx` and
`status-chip.tsx`, the last two of which already had no consumer — eleven icons, and most of what
remained of the first design's palette. The whole `night-*` family and `ochre-*` existed only for
that terminal card and its status chip; `brick-50` was never used at all. Four tokens are left, for
the activity stub and the composer's rule cards.

`showsDemoData` goes too. One fixture loader remains in the whole control plane, the vocabulary,
and it is one with no backend to read from.
