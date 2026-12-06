---
"@mcpshield/control-plane": minor
---

The composer records a version of the policy register, and the register gets its only writer.

Step 20a built `policy_versions`, four eyes in the schema and a signed artifact over the result,
and then nothing in the repository ever inserted a row. The composer's button re-ran the checks and
opened a demo server without recording anything. So changing the bank's policy was a screen, not an
act, and nothing about it reached the audit chain.

Proposing is now that act, and it is not a deployment. The author is the operator pressing the
button and the schema refuses an approver equal to the author, so the row is written with no
approver, no instant and no signature; the endpoint keeps serving the policy it already has. The
button reads "Propose this policy" for that reason, and a proposal lands in the register as
awaiting approval with one `policy_proposed` entry in the same hash chain as an agent's calls.

`version_number` is assigned as "last plus one" inside one SERIALIZABLE transaction whose first
statements set the timeouts and lock `policy_versions`. A lock is a utility command and fixes no
snapshot, so the `SELECT` after it sees the committed maximum; taking the maximum first would let
two proposals pick the same number. A `bigserial` was not an option for the same reason it was not
one for the audit chain: it loses values on rollback, and a gap in a register of policy versions
reads as a deleted version.

The IR address and the bundle digest recorded against a version come from the run the attack corpus
actually hit, not from a second compilation of the same text, and the rule is compiled and attacked
again on the press: a verdict rendered in a browser is not evidence.

Both Server Actions of the screen check the operator role themselves. An action is a POST endpoint
and this build of Next has no middleware in front of one, so the layout's redirect and the page's
404 protect the render and not a request sent straight to an action with its id. Without that gate
a caller nobody had identified could run the twenty-attack corpus in a loop and hold the
process-wide single-flight slot, which would make every operator's proposal come back busy.

Each outcome says only what the server knows. A row the register refused outright is reported as
recorded nothing; a write that never came back is reported as unconfirmed, with the list named as
the place to look, because a connection lost at COMMIT may have stored the version and pressing
again on the assumption that it did not is how one rule ends up in the register twice. A builder
that could not run is no longer reported as a rule that failed its checks. An audit entry the chain
did not confirm is surfaced to the operator rather than swallowed.

One correction to the previous step: a version is no longer called deployed just because the
endpoint is compiling that IR. In this version the endpoint builds its policy from the application's
own sample rule and not from the register, so a version proposed a second ago can carry the address
the endpoint is already serving while nobody has approved it, and the list would have claimed four
eyes was satisfied on the one screen whose job is to say whether it was. The match is still shown,
because it is true and it is the gap between what the register has agreed and what the endpoint is
doing, and the detail screen now says so in those words.

New screen: one version in full, with its requirement, the three digests a regulator can match, its
author, its approver and whether a signature is recorded. Recorded, not valid: nothing on that
screen verifies it.
