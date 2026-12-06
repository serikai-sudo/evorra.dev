import { describe, expect, it } from "vitest";

import { canonicalJson, compareCodeUnits, contentId } from "./canonical";
import {
  CROSS_DOMAIN_INVARIANT_IDS,
  CROSS_DOMAIN_INVARIANTS,
  type CrossDomainInvariantId,
  crossDomainInvariants,
  EGRESS_SINKS,
  type InvariantOutcome,
  type InvariantReport,
  type InvariantStatus,
} from "./cross-domain";
import { domainById, DOMAIN_REGISTRY } from "./domains";
import { restrictedClasses } from "./flow-semantics";
import { type IRVocabulary, liftToIR } from "./lift";
import { PROOF_ASSUMPTIONS, type ProofProperty, proveProperties } from "./prove";
import {
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_VOCABULARY,
} from "./test-support";
import type { CompileProposal } from "@mcpshield/policy-compiler";
import type { SecurityPolicyIR } from "./types";

// --- Fixtures -----------------------------------------------------------------------------------

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const hoursOnly = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_VOCABULARY);

const secrecyForbid = NORTH_STAR_RULES[2];
if (secrecyForbid === undefined) {
  throw new Error("fixture");
}

/** The secrecy forbid written for support agents only: a credit officer walks around it. */
const labelScopedDeny = irOf(
  {
    kind: "policies",
    rules: [...NORTH_STAR_RULES.slice(0, 2), { ...secrecyForbid, principalLabels: ["support"] }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

/** A profile that covers the named domains, so a declaration can be told from a silence. */
function profileOf(ir: SecurityPolicyIR, only: readonly string[]): unknown {
  return {
    version: "profile-v1",
    irId: contentId("ir", ir),
    domains: DOMAIN_REGISTRY.filter((domain) => only.includes(domain.id)).map((domain) => ({
      domainId: domain.id,
      schemaVersion: "v1",
      applicability: "applicable",
      enforcementTarget: domain.enforcementTarget,
      verificationMethod: domain.verificationMethod,
      requirements: [
        { id: `${domain.slug}-1`, status: "specified", mandatory: false, traceId: "trace" },
      ],
      evidenceRefs: [],
      failureMode: "fail_closed",
      dependencies: [...domain.dependencies],
    })),
  };
}

// --- Helpers ------------------------------------------------------------------------------------

function reportOf(ir: SecurityPolicyIR, profile?: unknown, options?: unknown): InvariantReport {
  const result = crossDomainInvariants(ir, profile, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function outcomeOf(report: InvariantReport, id: CrossDomainInvariantId): InvariantOutcome {
  const outcome = report.invariants.find((entry) => entry.id === id);
  if (outcome === undefined) {
    throw new Error(id);
  }
  return outcome;
}

/** The prover's own verdict, mapped the way the module maps it. */
function provenStatus(ir: SecurityPolicyIR, properties: readonly ProofProperty[]): InvariantStatus {
  if (properties.length === 0) {
    return "unknown";
  }
  const result = proveProperties(ir, properties);
  if (!result.ok) {
    throw new Error(result.code);
  }
  if (result.report.properties.some((proof) => proof.status === "refuted")) {
    return "refuted";
  }
  return result.report.properties.every((proof) => proof.status === "proven")
    ? "proven"
    : "unknown";
}

function egressProperties(ir: SecurityPolicyIR): readonly ProofProperty[] {
  const restricted = restrictedClasses(ir);
  if (restricted === undefined) {
    throw new Error("restricted");
  }
  return [...restricted].sort(compareCodeUnits).flatMap((dataClass) =>
    EGRESS_SINKS.map((sink): ProofProperty => ({
      kind: "data_class_cannot_egress",
      dataClass,
      sink,
    })),
  );
}

// --- Proof-backed -------------------------------------------------------------------------------

describe("crossDomainInvariants: proven only from the prover", () => {
  it("proves both statements on the north star, and agrees with the prover run directly", () => {
    const report = reportOf(northStar);
    expect(report.version).toBe("invariants-v1");
    // A `proven` verdict is about the IR under the prover's reference semantics; the report says
    // on what that rests instead of leaving a reader to assume more.
    expect(report.assumptions).toEqual([...PROOF_ASSUMPTIONS]);
    expect(report.invariants.map((entry) => entry.id)).toEqual([...CROSS_DOMAIN_INVARIANT_IDS]);
    const rights = outcomeOf(report, "effective_rights_subset_user");
    const flow = outcomeOf(report, "forbidden_flow_unreachable");
    expect(rights.status).toBe("proven");
    expect(flow.status).toBe("proven");
    expect(rights.reason).toBeUndefined();
    expect(rights.checked).toBeGreaterThan(0);
    expect(provenStatus(northStar, [{ kind: "no_privilege_escalation" }])).toBe(rights.status);
    expect(provenStatus(northStar, egressProperties(northStar))).toBe(flow.status);
    // Every invariant names domains the registry declares.
    for (const invariant of CROSS_DOMAIN_INVARIANTS) {
      for (const domainId of invariant.domainIds) {
        expect(domainById(domainId)).toBeDefined();
      }
    }
  });

  it("refutes both statements when a deny binds one agent label only", () => {
    const report = reportOf(labelScopedDeny);
    const rights = outcomeOf(report, "effective_rights_subset_user");
    const flow = outcomeOf(report, "forbidden_flow_unreachable");
    // An agent without the `support` label reaches what one with it may not: escalation by
    // dropping a label, and banking secrecy then reaches the agent.
    expect(rights.status).toBe("refuted");
    expect(flow.status).toBe("refuted");
    expect(provenStatus(labelScopedDeny, [{ kind: "no_privilege_escalation" }])).toBe("refuted");
    expect(provenStatus(labelScopedDeny, egressProperties(labelScopedDeny))).toBe("refuted");
    expect(report.summary.refuted).toBe(2);
    expect(report.summary.proven).toBe(0);
  });

  it("does not call a statement proven when there was nothing to prove", () => {
    // A deny by hour alone restricts no data class, so the flow statement makes no claim.
    expect(restrictedClasses(hoursOnly)?.size).toBe(0);
    const flow = outcomeOf(reportOf(hoursOnly), "forbidden_flow_unreachable");
    expect(flow.status).toBe("unknown");
    expect(flow.reason).toBe("vacuous");
    expect(flow.checked).toBe(0);
    // Monotonicity still holds there, and is still proven by exhaustion.
    expect(outcomeOf(reportOf(hoursOnly), "effective_rights_subset_user").status).toBe("proven");
  });

  it("never reports proven when the prover ran out of budget", () => {
    const report = reportOf(northStar, undefined, { proofBudget: 1 });
    for (const id of ["effective_rights_subset_user", "forbidden_flow_unreachable"] as const) {
      const outcome = outcomeOf(report, id);
      expect(outcome.status, id).toBe("unknown");
      expect(outcome.reason, id).toBe("budget_exhausted");
    }
    // A small budget may leave a statement undecided; it may never make one true.
    for (const budget of [1, 10, 1000]) {
      const small = reportOf(northStar, undefined, { proofBudget: budget });
      for (const outcome of small.invariants) {
        if (outcome.method === "proof") {
          expect(outcome.status === "proven" ? "proven" : "not-proven").toBe("not-proven");
        }
      }
    }
    const invalid = crossDomainInvariants(northStar, undefined, { budget: 10 });
    expect(invalid.ok ? "ok" : `${invalid.code} ${invalid.path}`).toBe(
      "invalid_options options.[key]",
    );
    const negative = crossDomainInvariants(northStar, undefined, { proofBudget: 0 });
    expect(negative.ok ? "ok" : negative.code).toBe("invalid_options");
  });
});

// --- Mechanism-backed and declared ---------------------------------------------------------------

describe("crossDomainInvariants: the statements this package does not decide", () => {
  it("separates a mechanism elsewhere from a declaration and from a silence", () => {
    const silent = reportOf(northStar);
    const declared = reportOf(northStar, profileOf(northStar, ["05", "16", "19"]));
    // A mechanism another package implements and tests: reported, never proven. Every `platform`
    // invariant behaves this way, and a profile claiming the domain does not change it — domain 05
    // is claimed by `declared` here and its mechanism still reads `partial_mechanism`.
    // The list is written out so that a new `platform` invariant has to be added here too, and
    // cannot quietly skip this check.
    const platformIds = [
      "untrusted_tool_not_executed",
      "audit_trail_integrity",
      "resource_resilience_enforced",
      "control_plane_integrity",
      "identity_integrity",
    ] as const;
    expect(
      CROSS_DOMAIN_INVARIANTS.filter((invariant) => invariant.method === "platform").map(
        (invariant) => invariant.id,
      ),
    ).toEqual([
      "untrusted_tool_not_executed",
      "audit_trail_integrity",
      "resource_resilience_enforced",
      "control_plane_integrity",
      "identity_integrity",
    ]);
    for (const report of [silent, declared]) {
      for (const id of platformIds) {
        const mechanism = outcomeOf(report, id);
        expect(mechanism.status, id).toBe("enforced");
        expect(mechanism.reason, id).toBe("partial_mechanism");
        expect(mechanism.checked, id).toBe(0);
      }
    }
    // No mechanism: declared when the profile claims the domain, unknown when nobody claimed it.
    for (const id of ["approval_matches_action", "tenant_isolation_preserved"] as const) {
      expect(outcomeOf(silent, id).status, id).toBe("unknown");
      expect(outcomeOf(silent, id).reason, id).toBe("not_declared");
      expect(outcomeOf(declared, id).status, id).toBe("declared");
      expect(outcomeOf(declared, id).reason, id).toBe("no_mechanism");
    }
    // A declaration has to claim something: a domain listed as not applicable, or one whose every
    // requirement reads `not_enforced`, has declared nothing.
    const hollow = (over: Record<string, unknown>): unknown => ({
      version: "profile-v1",
      irId: contentId("ir", northStar),
      domains: DOMAIN_REGISTRY.filter((domain) => ["05", "16"].includes(domain.id)).map(
        (domain) => ({
          domainId: domain.id,
          schemaVersion: "v1",
          applicability: "applicable",
          enforcementTarget: domain.enforcementTarget,
          verificationMethod: domain.verificationMethod,
          requirements: [{ id: "r-1", status: "specified", mandatory: false, traceId: "trace" }],
          evidenceRefs: [],
          failureMode: "fail_closed",
          dependencies: [...domain.dependencies],
          ...(domain.id === "16" ? over : {}),
        }),
      ),
    });
    expect(outcomeOf(reportOf(northStar, hollow({})), "approval_matches_action").status).toBe(
      "declared",
    );
    for (const over of [
      { applicability: "not_applicable" },
      { requirements: [{ id: "r-1", status: "not_enforced", mandatory: false, traceId: "t" }] },
      { requirements: [] },
    ]) {
      const outcome = outcomeOf(reportOf(northStar, hollow(over)), "approval_matches_action");
      expect(outcome.status, JSON.stringify(over)).toBe("unknown");
      expect(outcome.reason, JSON.stringify(over)).toBe("not_declared");
    }
    // A profile can only show what was claimed; it never raises a proof-backed statement.
    const claimedLayers = reportOf(
      labelScopedDeny,
      profileOf(labelScopedDeny, ["01", "02", "03", "04"]),
    );
    expect(outcomeOf(claimedLayers, "effective_rights_subset_user").status).toBe("refuted");
  });

  it("is deterministic, frozen, and free of the IR's own words", () => {
    const first = reportOf(labelScopedDeny, profileOf(labelScopedDeny, ["05", "16"]));
    const text = canonicalJson(first);
    for (let round = 0; round < 10; round += 1) {
      expect(
        canonicalJson(reportOf(labelScopedDeny, profileOf(labelScopedDeny, ["05", "16"]))),
      ).toBe(text);
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.invariants)).toBe(true);
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
    expect(first.summary.enforced + first.summary.declared + first.summary.refuted).toBe(
      first.invariants.length - first.summary.unknown - first.summary.proven,
    );
    // Nothing of the vocabulary leaks: ids, statuses, reasons and the IR address only.
    const words = new Set<string>();
    for (const subject of labelScopedDeny.subjects) {
      words.add(subject.id);
    }
    for (const resource of labelScopedDeny.resources) {
      words.add(resource.id);
    }
    for (const branch of labelScopedDeny.branches) {
      words.add(branch.id);
    }
    for (const word of words) {
      expect(text.includes(word), word).toBe(false);
    }
    const failures = [
      crossDomainInvariants({ version: "ir-v2" }),
      crossDomainInvariants(labelScopedDeny, { version: "profile-v2" }),
      // A profile written for another policy may not be applied to this one.
      crossDomainInvariants(labelScopedDeny, profileOf(northStar, ["05", "16"])),
    ];
    expect(
      failures.map((failure) => (failure.ok ? "ok" : `${failure.code} ${failure.path}`)),
    ).toEqual([
      "invalid_ir ir.version",
      "invalid_profile profile.version",
      "invalid_profile profile.irId",
    ]);
  });
});
