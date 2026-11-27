---
"@mcpshield/security-ir": minor
---

The 25-domain security model (step 5.0): a versioned, checkable foundation for the whole attack
surface of an agentic deployment, where four of the domains are built and twenty-one are not.

- `DOMAIN_REGISTRY` names the 25 domains with their priority, where enforcement belongs, how each
  would be verified, and the dependencies between them. `REGISTRY_ID` is its content address, so
  two deployments compare only when they speak about the same model; `isConsistentRegistry`
  refuses a hand-built registry carrying an address it does not hash to.
- `validateProfile` checks a deployment's `SecurityProfile` against the registry: unknown domains,
  dependencies that are absent or under-declared, cycles, duplicate requirement ids — and refuses
  a `proven` claim for a domain no formal check can discharge.
- `domainCoverage` derives each domain's status instead of believing it. The four built layers are
  judged by re-deriving them from the IR and re-running `crossLayerCheck` per layer; domains 01 and
  04 additionally need their cross-domain invariant proven, so a policy that is faithfully enforced
  yet lets a privilege escalate reads `enforced`, never `proven`. Everything else carries exactly
  what the profile claims, labelled as a claim and capped below `proven`. The deploy gate blocks on
  an unmet mandatory requirement of a priority-A domain, and on any refuted invariant.
- `crossDomainInvariants` reports the statements that cut across domains. `proven` comes only from
  the Proof Engine exhausting the request lattice; a refuted statement says so rather than hiding
  behind `unknown`, a statement with nothing to prove is `vacuous`, and a mechanism another package
  implements is `enforced`, never proven here. The report carries the prover's assumptions, so
  `proven` is not mistaken for "enforced by Cedar, the database and the network".
- A profile is bound to the policy it was written for: its `irId` must be the content address of
  the IR it is applied to, or a profile written elsewhere could carry its declarations, and drop a
  mandatory requirement, onto a different policy. The registry's lookup tables are reached through
  functions rather than exported as a Map and a Set, which `deepFreeze` cannot protect.

No new dependencies and no new package edges: the four lowerings, the prover and the oracle are
read, not changed.
