---
"@mcpshield/control-plane": patch
---

Governance reads the operator register and approves a policy version with a second pair of eyes.

The approval half of `policy_versions` had no writer: every proposal stayed pending for ever, so
the four-eyes rule the database enforces had no second operator anywhere in the product. The
screen adds one, and with it an Ed25519 signature over the instant the register records and a
`policy_approved` entry in the same chain as an agent's calls.

The approval reads its row under the row lock, so a second operator pressing at the same moment is
told the version is already approved rather than signing a second one. It verifies its own
signature before writing, because the register makes an approval final and a signature this
deployment cannot read back would leave that version permanently unattestable. And it refuses an
approver the register no longer lists as active, which a fifteen-minute session cannot know.

An admin may add a **reader**, and only a reader. Whoever creates an account sees its first
password and this build has no way for the new operator to change it, so an account that could
approve would hand one admin two approving identities.

Domain 20 of the passport now follows the register: the live passport carries the signed approval
of the policy the endpoint is enforcing, and attests `controlPlaneIntegrity`, exactly when such an
approval exists and verifies. Until then it says nothing about the domain.
