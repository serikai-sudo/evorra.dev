import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { canonicalJson, contentId } from "./canonical";
import {
  type CoverageReport,
  domainCoverage,
  type DomainCoverage,
  EVIDENCE_CODES,
  GATE_REASONS,
} from "./coverage";
import { crossLayerCheck } from "./cross-layer";
import {
  CROSS_DOMAIN_INVARIANT_IDS,
  crossDomainInvariants,
  INVARIANT_REASONS,
  INVARIANT_STATUSES,
} from "./cross-domain";
import { DOMAIN_STATUSES } from "./domain-contract";
import {
  DOMAIN_PRIORITIES,
  DOMAIN_REGISTRY,
  FORMALLY_VERIFIABLE_IDS,
  REGISTRY_ID,
} from "./domains";
import { type IRVocabulary, liftToIR } from "./lift";
import { validateIR } from "./validate";
import { cedarLowering } from "./lower-cedar";
import { databaseEnforcement, databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import { PROOF_ASSUMPTIONS, proveProperties } from "./prove";
import {
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_NETWORK,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_RULES,
  NORTH_STAR_STORAGE,
  NORTH_STAR_VOCABULARY,
  scriptedModel,
} from "./test-support";
import type { CompileProposal } from "@mcpshield/policy-compiler";
import type { SecurityPolicyIR } from "./types";

// --- Fixtures -----------------------------------------------------------------------------------

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(`${lifted.code} ${lifted.path ?? ""}`);
  }
  return lifted.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);

const secrecyForbid = NORTH_STAR_RULES[2];
if (secrecyForbid === undefined) {
  throw new Error("fixture");
}

/** The secrecy forbid bound to one agent label: faithfully enforced, yet escapable. */
const labelScopedDeny = irOf(
  {
    kind: "policies",
    rules: [...NORTH_STAR_RULES.slice(0, 2), { ...secrecyForbid, principalLabels: ["support"] }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

/** A class deny scoped by hour: it protects rows, but cannot withhold that class's columns. */
const conditional = irOf(
  {
    kind: "policies",
    rules: [
      ...NORTH_STAR_RULES,
      {
        effect: "forbid",
        actions: ["invokeTool"],
        resource: { anyTool: true },
        conditions: { dataClassIn: ["pii"], hourRange: { from: 0, to: 9 } },
      },
    ],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

const MANY_LABELS = ["label_a", "label_b", "label_c", "label_d", "label_e", "label_f", "label_g"];

/** Too many label sets for the layer check's lattice: nothing about the layers can be certified. */
const manyLabels = irOf(
  {
    kind: "policies",
    rules: MANY_LABELS.map((label) => ({
      effect: "permit" as const,
      principalLabels: [label],
      actions: ["invokeTool" as const],
      resource: { anyTool: true as const },
    })),
  },
  { ...NORTH_STAR_CONTEXT, agentLabels: MANY_LABELS },
);

/** A policy with no rules at all: deny by default, and nothing proven about any layer. */
const emptyRules = ((): SecurityPolicyIR => {
  const validated = validateIR({
    version: "ir-v1",
    subjects: [],
    resources: [],
    dataClasses: [],
    branches: [],
    rules: [],
  });
  if (!validated.ok) {
    throw new Error(validated.path);
  }
  return validated.ir;
})();

const LEAKS = {
  tool: "leak-tool-alpha",
  label: "leak_label_beta",
  role: "leak_role_gamma",
  branch: "leak-branch-delta",
  owner: "leak-owner-epsilon",
  trace: "leak-trace-zeta",
  evidence: "leak-evidence-eta",
} as const;

const leaky = irOf(
  {
    kind: "policies",
    rules: [
      {
        effect: "permit",
        principalLabels: [LEAKS.label],
        actions: ["invokeTool"],
        resource: { tool: LEAKS.tool },
      },
      { effect: "forbid", actions: ["invokeTool"], resource: { anyTool: true } },
    ],
  },
  {
    tools: [{ id: LEAKS.tool, arguments: {} }],
    agentLabels: [LEAKS.label],
    userRoles: [LEAKS.role],
    branches: [LEAKS.branch],
  },
);

// --- Helpers ------------------------------------------------------------------------------------

type Entry = Record<string, unknown>;

function profileOf(ir: SecurityPolicyIR, overrides: Readonly<Record<string, Entry>> = {}): unknown {
  return {
    version: "profile-v1",
    irId: contentId("ir", ir),
    domains: DOMAIN_REGISTRY.map((domain) => ({
      domainId: domain.id,
      schemaVersion: "v1",
      applicability: "applicable",
      enforcementTarget: domain.enforcementTarget,
      verificationMethod: domain.verificationMethod,
      requirements: [
        {
          id: `${domain.slug}-1`,
          status: "specified",
          mandatory: false,
          traceId: `trace-${domain.id}`,
        },
      ],
      evidenceRefs: [],
      failureMode: "fail_closed",
      dependencies: [...domain.dependencies],
      ...(overrides[domain.id] ?? {}),
    })),
  };
}

function reportOf(ir: SecurityPolicyIR, profile?: unknown, options?: unknown): CoverageReport {
  const result = domainCoverage(ir, profile, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function entryOf(report: CoverageReport, domainId: string): DomainCoverage {
  const found = report.domains.find((domain) => domain.domainId === domainId);
  if (found === undefined) {
    throw new Error(domainId);
  }
  return found;
}

function statusMap(report: CoverageReport): Record<string, string> {
  return Object.fromEntries(report.domains.map((domain) => [domain.domainId, domain.status]));
}

// --- Derived coverage ---------------------------------------------------------------------------

describe("domainCoverage: status is derived, never believed", () => {
  it("proves the four built layers of the north star and declares nothing else", () => {
    const report = reportOf(northStar);
    expect(report.version).toBe("coverage-v1");
    expect(report.registryId).toBe(REGISTRY_ID);
    expect(report.irId).toBe(contentId("ir", northStar));
    expect(report.domains).toHaveLength(25);
    expect(report.domains.map((domain) => domain.domainId)).toEqual(
      DOMAIN_REGISTRY.map((domain) => domain.id),
    );
    for (const domainId of ["01", "02", "03", "04"]) {
      expect(entryOf(report, domainId).status, domainId).toBe("proven");
      expect(entryOf(report, domainId).backedBy, domainId).toContain("cross_layer");
    }
    expect(entryOf(report, "01").backedBy).toEqual([
      "cross_layer",
      "proof_effective_rights_subset_user",
    ]);
    expect(entryOf(report, "04").backedBy).toEqual([
      "cross_layer",
      "proof_forbidden_flow_unreachable",
    ]);
    // Without a profile nothing else is claimed, so nothing else is reported as held.
    for (const domain of report.domains.slice(4)) {
      expect(domain.status, domain.domainId).toBe("not_enforced");
      expect(domain.backedBy, domain.domainId).toEqual(["none"]);
    }
    expect(report.byStatus).toEqual({
      not_enforced: 21,
      specified: 0,
      enforced: 0,
      proven: 4,
    });
    expect(report.deployGate).toBe("clear");
    expect(report.blockers).toEqual([]);
  });

  it("reads a faithful but partial database projection as enforced, not proven", () => {
    expect(
      conditional.rules.filter((rule) => databaseEnforcement(rule, conditional) === "partial"),
    ).toHaveLength(1);
    const report = reportOf(conditional);
    expect(entryOf(report, "02").status).toBe("enforced");
    expect(entryOf(report, "02").backedBy).toEqual(["cross_layer"]);
    // The layers that stay exact keep their proof.
    expect(entryOf(report, "01").status).toBe("proven");
    expect(entryOf(report, "03").status).toBe("proven");
  });

  it("drops a layer out of proven when its cross-domain invariant is refuted, and blocks", () => {
    const report = reportOf(labelScopedDeny);
    // Cedar enforces this policy exactly; the policy itself lets a privilege escalate.
    expect(entryOf(report, "01").status).toBe("enforced");
    expect(entryOf(report, "04").status).toBe("enforced");
    expect(entryOf(report, "03").status).toBe("proven");
    expect(report.deployGate).toBe("blocked");
    expect(report.blockers).toEqual([
      {
        reason: "invariant_refuted",
        invariant: "effective_rights_subset_user",
        domainIds: ["01", "05", "13"],
      },
      {
        reason: "invariant_refuted",
        invariant: "forbidden_flow_unreachable",
        domainIds: ["04", "14", "25"],
      },
    ]);
    for (const blocker of report.blockers) {
      expect(GATE_REASONS).toContain(blocker.reason);
    }
  });

  it("blocks a release on an unmet mandatory requirement of a priority-A domain only", () => {
    const unmet = {
      requirements: [{ id: "r", status: "not_enforced", mandatory: true, traceId: "t" }],
    };
    const met = { requirements: [{ id: "r", status: "enforced", mandatory: true, traceId: "t" }] };
    const optional = {
      requirements: [{ id: "r", status: "not_enforced", mandatory: false, traceId: "t" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "11": unmet }));
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "11" }]);
    expect(entryOf(blocked, "11").status).toBe("not_enforced");
    // The same requirement, met, clears the gate.
    expect(reportOf(northStar, profileOf(northStar, { "11": met })).deployGate).toBe("clear");
    // An unmet requirement that is not mandatory does not block.
    expect(reportOf(northStar, profileOf(northStar, { "11": optional })).deployGate).toBe("clear");
    // Priority B and C are reported, never gating.
    for (const domainId of ["09", "16", "24", "13", "14", "21", "25"]) {
      const report = reportOf(northStar, profileOf(northStar, { [domainId]: unmet }));
      expect(report.deployGate, domainId).toBe("clear");
      expect(entryOf(report, domainId).status, domainId).toBe("not_enforced");
    }
  });

  it("carries the profile's claim for the domains it cannot verify, and never above enforced", () => {
    const claim = (status: string): Entry => ({
      requirements: [{ id: "r", status, mandatory: false, traceId: "t" }],
    });
    const overrides: Record<string, Entry> = {};
    for (const domain of DOMAIN_REGISTRY) {
      overrides[domain.id] = claim("enforced");
    }
    const report = reportOf(northStar, profileOf(northStar, overrides));
    for (const domain of report.domains) {
      if (["01", "02", "03", "04"].includes(domain.domainId)) {
        // Derived, not taken from the claim.
        expect(domain.status, domain.domainId).toBe("proven");
        expect(domain.backedBy, domain.domainId).toContain("cross_layer");
      } else {
        expect(domain.status, domain.domainId).toBe("enforced");
        expect(domain.backedBy, domain.domainId).toEqual(["profile"]);
      }
    }
    // No accepted profile can push a domain outside the four layers to proven: the contract
    // refuses the claim, so the derivation never sees one.
    for (const domain of DOMAIN_REGISTRY.slice(4)) {
      const result = domainCoverage(
        northStar,
        profileOf(northStar, { [domain.id]: claim("proven") }),
      );
      expect(result.ok ? "ok" : result.code, domain.id).toBe("invalid_profile");
    }
    for (const status of ["specified", "not_enforced"]) {
      const some = reportOf(northStar, profileOf(northStar, { "11": claim(status) }));
      expect(entryOf(some, "11").status).toBe(status);
    }
  });

  it("counts every domain exactly once, by status and by priority", () => {
    for (const ir of [northStar, conditional, labelScopedDeny]) {
      for (const profile of [undefined, profileOf(ir)]) {
        const report = reportOf(ir, profile);
        const counted = Object.values(report.byStatus).reduce((sum, value) => sum + value, 0);
        expect(counted).toBe(25);
        for (const status of DOMAIN_STATUSES) {
          expect(report.byStatus[status]).toBe(
            report.domains.filter((domain) => domain.status === status).length,
          );
        }
        let perPriority = 0;
        for (const priority of DOMAIN_PRIORITIES) {
          const tally = report.byPriority[priority];
          for (const status of DOMAIN_STATUSES) {
            expect(tally[status]).toBe(
              report.domains.filter(
                (domain) => domain.priority === priority && domain.status === status,
              ).length,
            );
            perPriority += tally[status];
          }
        }
        expect(perPriority).toBe(25);
        expect(report.invariants.invariants.map((entry) => entry.id)).toEqual([
          ...CROSS_DOMAIN_INVARIANT_IDS,
        ]);
      }
    }
  });

  it("is deterministic, frozen and plain", () => {
    const profile = profileOf(labelScopedDeny);
    const first = reportOf(labelScopedDeny, profile);
    const text = canonicalJson(first);
    for (let round = 0; round < 10; round += 1) {
      expect(canonicalJson(reportOf(labelScopedDeny, profile))).toBe(text);
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.domains)).toBe(true);
    expect(Object.isFrozen(first.domains[0])).toBe(true);
    expect(Object.isFrozen(first.invariants.invariants)).toBe(true);
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
  });

  it("carries no word of the IR or of the profile: safe to sign and show", () => {
    const profile = {
      version: "profile-v1",
      irId: contentId("ir", leaky),
      domains: DOMAIN_REGISTRY.map((domain) => ({
        domainId: domain.id,
        schemaVersion: "v1",
        applicability: "applicable",
        enforcementTarget: domain.enforcementTarget,
        verificationMethod: domain.verificationMethod,
        requirements: [
          {
            id: `${domain.slug}-1`,
            owner: LEAKS.owner,
            status: "enforced",
            mandatory: false,
            traceId: LEAKS.trace,
          },
        ],
        evidenceRefs: [LEAKS.evidence],
        failureMode: "fail_closed",
        dependencies: [...domain.dependencies],
      })),
    };
    const report = reportOf(leaky, profile);
    const text = canonicalJson(report);
    for (const secret of Object.values(LEAKS)) {
      expect(text.includes(secret), secret).toBe(false);
    }
    const allowed = new Set<string>([
      ...DOMAIN_REGISTRY.map((domain) => domain.id),
      ...DOMAIN_REGISTRY.map((domain) => domain.slug),
      ...DOMAIN_STATUSES,
      ...DOMAIN_PRIORITIES,
      ...EVIDENCE_CODES,
      ...GATE_REASONS,
      ...CROSS_DOMAIN_INVARIANT_IDS,
      ...INVARIANT_STATUSES,
      ...INVARIANT_REASONS,
      ...PROOF_ASSUMPTIONS,
      "coverage-v1",
      "invariants-v1",
      "proof",
      "platform",
      "declaration",
      "clear",
      "blocked",
      REGISTRY_ID,
      contentId("ir", leaky),
    ]);
    const values = (input: unknown): string[] => {
      if (typeof input === "string") {
        return [input];
      }
      if (Array.isArray(input)) {
        return input.flatMap((item: unknown) => values(item));
      }
      if (typeof input === "object" && input !== null) {
        return Object.values(input as Record<string, unknown>).flatMap((item) => values(item));
      }
      return [];
    };
    for (const value of values(report)) {
      expect(allowed.has(value), value).toBe(true);
    }
  });

  it("closes the gate when the proof that would have cleared it did not run", () => {
    // The prover answers `unknown` on a budget this small. An undecided statement is no better
    // than a refuted one for a release decision: the gate stays closed either way.
    const starved = reportOf(northStar, undefined, { proofBudget: 1 });
    expect(starved.deployGate).toBe("blocked");
    expect(starved.blockers).toEqual([
      {
        reason: "invariant_undecided",
        invariant: "effective_rights_subset_user",
        domainIds: ["01", "05", "13"],
      },
      {
        reason: "invariant_undecided",
        invariant: "forbidden_flow_unreachable",
        domainIds: ["04", "14", "25"],
      },
    ]);
    expect(entryOf(starved, "01").status).toBe("enforced");
    expect(entryOf(starved, "04").status).toBe("enforced");
    // A caller cannot turn a refuted statement into a clear gate by starving the prover.
    const refuted = reportOf(labelScopedDeny);
    const starvedRefuted = reportOf(labelScopedDeny, undefined, { proofBudget: 1 });
    expect(refuted.deployGate).toBe("blocked");
    expect(starvedRefuted.deployGate).toBe("blocked");
    // Nothing to prove is not the same as undecided, and does not block.
    const hoursOnly = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_VOCABULARY);
    const vacuous = reportOf(hoursOnly);
    expect(
      vacuous.invariants.invariants.find((entry) => entry.id === "forbidden_flow_unreachable")
        ?.reason,
    ).toBe("vacuous");
    expect(vacuous.deployGate).toBe("clear");
    // Declaration-backed statements never gate: a silence is not an undecided proof.
    expect(
      vacuous.blockers.some(
        (blocker) => blocker.reason === "invariant_undecided" && "invariant" in blocker,
      ),
    ).toBe(false);
  });

  it("blocks when a built layer cannot be certified, with no profile needed", () => {
    const report = reportOf(manyLabels);
    for (const domainId of ["01", "02", "03", "04"]) {
      expect(entryOf(report, domainId).status, domainId).toBe("not_enforced");
    }
    expect(report.deployGate).toBe("blocked");
    expect(report.blockers.filter((blocker) => blocker.reason === "layer_not_enforced")).toEqual([
      { reason: "layer_not_enforced", domainId: "01" },
      { reason: "layer_not_enforced", domainId: "02" },
      { reason: "layer_not_enforced", domainId: "03" },
      { reason: "layer_not_enforced", domainId: "04" },
    ]);
  });

  it("does not call an empty policy proven: a vacuous projection is no proof", () => {
    const report = reportOf(emptyRules);
    for (const domainId of ["01", "02", "03", "04"]) {
      expect(entryOf(report, domainId).status, domainId).toBe("enforced");
    }
    // Only the four built layers are ever derived; every other domain is a declaration.
    for (const domain of report.domains) {
      expect(domain.backedBy.includes("cross_layer"), domain.domainId).toBe(
        FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      );
    }
  });

  it("refuses a profile written for another policy", () => {
    const foreign = profileOf(labelScopedDeny);
    const result = domainCoverage(northStar, foreign);
    expect(result.ok ? "ok" : `${result.code} ${result.path}`).toBe("invalid_profile profile.irId");
    // The same profile, applied to the policy it was written for, is accepted.
    expect(domainCoverage(labelScopedDeny, foreign).ok).toBe(true);
    // A swapped profile cannot drop a mandatory requirement of a priority-A domain.
    const unmet = {
      requirements: [{ id: "r", status: "not_enforced", mandatory: true, traceId: "t" }],
    };
    expect(domainCoverage(northStar, profileOf(labelScopedDeny, { "11": unmet })).ok).toBe(false);
    expect(reportOf(northStar, profileOf(northStar, { "11": unmet })).deployGate).toBe("blocked");
  });

  it("refuses an invalid IR, profile or options with a value-free path", () => {
    const failures = [
      domainCoverage({ version: "ir-v2" }),
      domainCoverage(undefined),
      domainCoverage(northStar, { version: "profile-v1", irId: "nope", domains: [] }),
      domainCoverage(northStar, undefined, { proofBudget: 0 }),
      domainCoverage(northStar, undefined, { "SECRET-OPTION": 1 }),
      domainCoverage(northStar, undefined, "budget"),
    ];
    expect(
      failures.map((failure) => (failure.ok ? "ok" : `${failure.code} ${failure.path}`)),
    ).toEqual([
      "invalid_ir ir.version",
      "invalid_ir ir",
      "invalid_profile profile.irId",
      "invalid_options options.proofBudget",
      "invalid_options options.[key]",
      "invalid_options options",
    ]);
  });
});

// --- Integration --------------------------------------------------------------------------------

describe("domainCoverage: on the compiled north star", () => {
  it("agrees with the layer check and the prover run on their own", async () => {
    const compiled = await createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL)).compile(
      NORTH_STAR_REQUIREMENT,
      NORTH_STAR_CONTEXT,
    );
    expect(compiled.status).toBe("compiled");
    const ir = irOf(NORTH_STAR_PROPOSAL, {
      ...NORTH_STAR_CONTEXT,
      storage: NORTH_STAR_STORAGE,
      network: NORTH_STAR_NETWORK,
    });
    const cedar = cedarLowering.lower(ir);
    const database = databaseLowering.lower(ir);
    const network = networkLowering.lower(ir);
    const dataFlow = dataFlowLowering.lower(ir);
    if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
      throw new Error("lowering");
    }
    const consistency = crossLayerCheck(ir, {
      cedar: cedar.output,
      database: database.output,
      network: network.output,
      dataFlow: dataFlow.output,
    });
    expect(consistency.consistent).toBe(true);
    expect(consistency.fullyEnforced).toBe(true);
    const escalation = proveProperties(ir, [{ kind: "no_privilege_escalation" }]);
    expect(escalation.ok && escalation.report.properties[0]?.status).toBe("proven");
    // The four layers are exact and both statements hold, so coverage says proven.
    const report = reportOf(ir);
    expect(statusMap(report)["01"]).toBe("proven");
    expect(statusMap(report)["04"]).toBe("proven");
    expect(report.deployGate).toBe("clear");
    // The standalone invariant report is the one coverage embedded.
    const invariants = crossDomainInvariants(ir);
    expect(invariants.ok && canonicalJson(invariants.report)).toBe(
      canonicalJson(report.invariants),
    );
  });

  it("produces byte-identical reports across runs of the whole pipeline", async () => {
    const run = async (): Promise<string> => {
      const compiler = createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL));
      const compiled = await compiler.compile(NORTH_STAR_REQUIREMENT, NORTH_STAR_CONTEXT);
      if (compiled.status !== "compiled") {
        throw new Error(compiled.status);
      }
      const ir = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
      return canonicalJson(reportOf(ir, profileOf(ir)));
    };
    const first = await run();
    expect(await run()).toBe(first);
    expect(await run()).toBe(first);
  });
});

describe("domainCoverage: tool-manifest attestation (domain 06)", () => {
  const ATTESTED = { attestations: { toolManifest: { bound: true, verified: true } } };

  function reasonOf(report: CoverageReport, id: string): string | undefined {
    return report.invariants.invariants.find((outcome) => outcome.id === id)?.reason;
  }

  it("reads domain 06 as enforced and backed by the signed manifest, with no profile", () => {
    const report = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(report, "06")).toEqual({
      domainId: "06",
      slug: "tool-mcp-integrity",
      priority: "A",
      status: "enforced",
      backedBy: ["signed_manifest"],
    });
    expect(reasonOf(report, "untrusted_tool_not_executed")).toBe("verified_mechanism");
    // Only domain 06 moves; the registry's other declared domains are untouched.
    const plain = reportOf(northStar);
    expect(entryOf(plain, "06").status).toBe("not_enforced");
    expect(entryOf(plain, "06").backedBy).toEqual(["none"]);
    expect(reasonOf(plain, "untrusted_tool_not_executed")).toBe("partial_mechanism");
    for (const domain of DOMAIN_REGISTRY) {
      if (domain.id !== "06") {
        expect(entryOf(report, domain.id), domain.id).toEqual(entryOf(plain, domain.id));
      }
    }
    // Alongside a profile the two sources are both named.
    const withProfile = reportOf(northStar, profileOf(northStar), ATTESTED);
    expect(entryOf(withProfile, "06").backedBy).toEqual(["profile", "signed_manifest"]);
    expect(entryOf(withProfile, "06").status).toBe("enforced");
    expect(EVIDENCE_CODES).toContain("signed_manifest");
    expect(INVARIANT_REASONS).toContain("verified_mechanism");
  });

  it("attests only on a literal true for both halves", () => {
    for (const attestations of [
      { toolManifest: { bound: true, verified: false } },
      { toolManifest: { bound: false, verified: true } },
      { toolManifest: { bound: false, verified: false } },
      {},
      undefined,
    ]) {
      const options = attestations === undefined ? undefined : { attestations };
      const report = reportOf(northStar, undefined, options);
      expect(entryOf(report, "06").status, JSON.stringify(options)).toBe("not_enforced");
      expect(entryOf(report, "06").backedBy).toEqual(["none"]);
      expect(reasonOf(report, "untrusted_tool_not_executed")).toBe("partial_mechanism");
      expect(report.deployGate).toBe("clear");
    }
    // A truthy non-boolean is not an attestation: the schema refuses it outright.
    for (const bad of ["true", 1, {}, [], null]) {
      const result = domainCoverage(northStar, undefined, {
        attestations: { toolManifest: { bound: true, verified: bad } },
      });
      expect(result, JSON.stringify(bad)).toEqual({
        ok: false,
        code: "invalid_options",
        path: "options.attestations.toolManifest.verified",
      });
    }
    expect(
      domainCoverage(northStar, undefined, {
        attestations: { toolManifest: { bound: true, verified: true }, extra: 1 },
      }),
    ).toEqual({ ok: false, code: "invalid_options", path: "options.attestations.[key]" });
    expect(
      domainCoverage(northStar, undefined, { attestations: { toolManifest: { bound: true } } }),
    ).toEqual({
      ok: false,
      code: "invalid_options",
      path: "options.attestations.toolManifest.verified",
    });
  });

  it("attests only on own data properties, not getters, prototypes or proxy traps", () => {
    const attestation = { bound: true, verified: true };
    /** An object that only inherits its properties: nothing is declared on it. */
    const inheriting = <T extends object>(proto: T): T => Object.create(proto) as T;
    const notAttestations: readonly unknown[] = [
      // Inherited flags: nothing was declared on the object itself.
      { toolManifest: inheriting(attestation) },
      inheriting({ toolManifest: attestation }),
      // A getter or a proxy trap can answer differently on a second read.
      {
        toolManifest: {
          bound: true,
          get verified(): boolean {
            return true;
          },
        },
      },
      {
        toolManifest: new Proxy(
          {},
          {
            get: () => true,
            getOwnPropertyDescriptor: () => undefined,
          },
        ),
      },
    ];
    for (const attestations of notAttestations) {
      // `domainCoverage` snapshots and parses, so these reach `isAttestedManifest` as plain data
      // or not at all; either way domain 06 must not read as attested.
      const result = domainCoverage(northStar, undefined, { attestations });
      if (result.ok) {
        expect(entryOf(result.report, "06").status, JSON.stringify(attestations)).toBe(
          "not_enforced",
        );
      } else {
        expect(result.code).toBe("invalid_options");
      }
    }
  });

  it("never lifts domain 06 to proven, and clears a mandatory requirement when attested", () => {
    const mandatory = {
      requirements: [{ id: "m-1", status: "specified", mandatory: true, traceId: "trace-06" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "06": mandatory }));
    expect(entryOf(blocked, "06").status).toBe("specified");
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "06" }]);
    const cleared = reportOf(northStar, profileOf(northStar, { "06": mandatory }), ATTESTED);
    expect(entryOf(cleared, "06").status).toBe("enforced");
    expect(cleared.deployGate).toBe("clear");
    expect(cleared.blockers).toEqual([]);
    // 06 is not formally verifiable, so neither an attestation nor a profile claim reaches proven.
    expect(FORMALLY_VERIFIABLE_IDS).not.toContain("06");
    const claimsProven = profileOf(northStar, {
      "06": {
        requirements: [{ id: "p-1", status: "enforced", mandatory: true, traceId: "trace-06" }],
      },
    });
    expect(entryOf(reportOf(northStar, claimsProven, ATTESTED), "06").status).toBe("enforced");
    expect(
      reportOf(northStar, undefined, ATTESTED).domains.every(
        (domain) => domain.status !== "proven" || FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      ),
    ).toBe(true);
  });

  it("keeps the embedded invariant report identical to the standalone one", () => {
    for (const options of [ATTESTED, undefined]) {
      const embedded = reportOf(northStar, undefined, options).invariants;
      const standalone = crossDomainInvariants(northStar, undefined, options);
      if (!standalone.ok) {
        throw new Error(standalone.code);
      }
      expect(canonicalJson(embedded)).toBe(canonicalJson(standalone.report));
    }
    // The attestation changes a reason and nothing else about the prover's work.
    const attested = reportOf(northStar, undefined, ATTESTED).invariants;
    const plain = reportOf(northStar).invariants;
    expect(attested.summary).toEqual(plain.summary);
    expect(attested.assumptions).toEqual(plain.assumptions);
    // Determinism and freezing survive the new option.
    const first = canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED));
    for (let run = 0; run < 5; run += 1) {
      expect(canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED))).toBe(first);
    }
    expect(Object.isFrozen(reportOf(northStar, undefined, ATTESTED))).toBe(true);
  });
});

describe("domainCoverage: audit-integrity attestation (domain 22)", () => {
  const ATTESTED = { attestations: { auditIntegrity: { bound: true, verified: true } } };
  const MANIFEST_ATTESTED = { attestations: { toolManifest: { bound: true, verified: true } } };

  function reasonOf(report: CoverageReport, id: string): string | undefined {
    return report.invariants.invariants.find((outcome) => outcome.id === id)?.reason;
  }

  it("reads domain 22 as enforced and backed by signed checkpoints, with no profile", () => {
    const report = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(report, "22")).toEqual({
      domainId: "22",
      slug: "audit-evidence-integrity",
      priority: "A",
      status: "enforced",
      backedBy: ["signed_checkpoints"],
    });
    expect(reasonOf(report, "audit_trail_integrity")).toBe("verified_mechanism");
    // Only domain 22 moves.
    const plain = reportOf(northStar);
    expect(entryOf(plain, "22").status).toBe("not_enforced");
    expect(entryOf(plain, "22").backedBy).toEqual(["none"]);
    expect(reasonOf(plain, "audit_trail_integrity")).toBe("partial_mechanism");
    for (const domain of DOMAIN_REGISTRY) {
      if (domain.id !== "22") {
        expect(entryOf(report, domain.id), domain.id).toEqual(entryOf(plain, domain.id));
      }
    }
    const withProfile = reportOf(northStar, profileOf(northStar), ATTESTED);
    expect(entryOf(withProfile, "22").backedBy).toEqual(["profile", "signed_checkpoints"]);
    expect(entryOf(withProfile, "22").status).toBe("enforced");
    expect(EVIDENCE_CODES).toContain("signed_checkpoints");
    expect(CROSS_DOMAIN_INVARIANT_IDS).toContain("audit_trail_integrity");
  });

  it("never lets one mechanism's attestation vouch for another", () => {
    // Both invariants are `platform`, so a shared flag would have made either attestation attest
    // both domains. Each reads only its own key.
    const manifestOnly = reportOf(northStar, undefined, MANIFEST_ATTESTED);
    expect(entryOf(manifestOnly, "06").status).toBe("enforced");
    expect(entryOf(manifestOnly, "06").backedBy).toEqual(["signed_manifest"]);
    expect(entryOf(manifestOnly, "22").status).toBe("not_enforced");
    expect(reasonOf(manifestOnly, "audit_trail_integrity")).toBe("partial_mechanism");

    const auditOnly = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(auditOnly, "22").status).toBe("enforced");
    expect(entryOf(auditOnly, "22").backedBy).toEqual(["signed_checkpoints"]);
    expect(entryOf(auditOnly, "06").status).toBe("not_enforced");
    expect(reasonOf(auditOnly, "untrusted_tool_not_executed")).toBe("partial_mechanism");

    // Both together: two mechanisms, two distinct evidence codes.
    const both = reportOf(northStar, undefined, {
      attestations: {
        toolManifest: { bound: true, verified: true },
        auditIntegrity: { bound: true, verified: true },
      },
    });
    expect(entryOf(both, "06").backedBy).toEqual(["signed_manifest"]);
    expect(entryOf(both, "22").backedBy).toEqual(["signed_checkpoints"]);
    expect(reasonOf(both, "untrusted_tool_not_executed")).toBe("verified_mechanism");
    expect(reasonOf(both, "audit_trail_integrity")).toBe("verified_mechanism");

    // Nor does either of them vouch for the identity resolver, nor it for them.
    expect(entryOf(both, "05").status).toBe("not_enforced");
    expect(reasonOf(both, "identity_integrity")).toBe("partial_mechanism");
    const identityOnly = reportOf(northStar, undefined, {
      attestations: { identityIntegrity: { bound: true, verified: true } },
    });
    expect(entryOf(identityOnly, "05").status).toBe("enforced");
    expect(entryOf(identityOnly, "06").status).toBe("not_enforced");
    expect(entryOf(identityOnly, "22").status).toBe("not_enforced");
  });

  it("attests only on a literal true for both halves", () => {
    for (const auditIntegrity of [
      { bound: true, verified: false },
      { bound: false, verified: true },
      { bound: false, verified: false },
    ]) {
      const report = reportOf(northStar, undefined, { attestations: { auditIntegrity } });
      expect(entryOf(report, "22").status, JSON.stringify(auditIntegrity)).toBe("not_enforced");
      expect(reasonOf(report, "audit_trail_integrity")).toBe("partial_mechanism");
      expect(report.deployGate).toBe("clear");
    }
    for (const bad of ["true", 1, {}, [], null]) {
      expect(
        domainCoverage(northStar, undefined, {
          attestations: { auditIntegrity: { bound: true, verified: bad } },
        }),
        JSON.stringify(bad),
      ).toEqual({
        ok: false,
        code: "invalid_options",
        path: "options.attestations.auditIntegrity.verified",
      });
    }
    expect(
      domainCoverage(northStar, undefined, { attestations: { auditIntegrity: { bound: true } } }),
    ).toEqual({
      ok: false,
      code: "invalid_options",
      path: "options.attestations.auditIntegrity.verified",
    });
  });

  it("attests only on own data properties, not getters, prototypes or proxy traps", () => {
    const attestation = { bound: true, verified: true };
    const inheriting = <T extends object>(proto: T): T => Object.create(proto) as T;
    const notAttestations: readonly unknown[] = [
      { auditIntegrity: inheriting(attestation) },
      inheriting({ auditIntegrity: attestation }),
      {
        auditIntegrity: {
          bound: true,
          get verified(): boolean {
            return true;
          },
        },
      },
      {
        auditIntegrity: new Proxy(
          {},
          { get: () => true, getOwnPropertyDescriptor: () => undefined },
        ),
      },
    ];
    for (const [index, attestations] of notAttestations.entries()) {
      const result = domainCoverage(northStar, undefined, { attestations });
      if (result.ok) {
        expect(entryOf(result.report, "22").status, String(index)).toBe("not_enforced");
      } else {
        expect(result.code, String(index)).toBe("invalid_options");
      }
    }
  });

  it("never lifts domain 22 to proven, and clears a mandatory requirement when attested", () => {
    const mandatory = {
      requirements: [{ id: "m-22", status: "specified", mandatory: true, traceId: "trace-22" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "22": mandatory }));
    expect(entryOf(blocked, "22").status).toBe("specified");
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "22" }]);
    const cleared = reportOf(northStar, profileOf(northStar, { "22": mandatory }), ATTESTED);
    expect(entryOf(cleared, "22").status).toBe("enforced");
    expect(cleared.deployGate).toBe("clear");
    // A platform invariant never gates on its own: only `proof` invariants do.
    expect(reportOf(northStar, undefined, ATTESTED).blockers).toEqual([]);
    // 22 is not formally verifiable, so nothing reaches proven.
    expect(FORMALLY_VERIFIABLE_IDS).not.toContain("22");
    const claimsProven = profileOf(northStar, {
      "22": {
        requirements: [{ id: "p-22", status: "enforced", mandatory: true, traceId: "trace-22" }],
      },
    });
    expect(entryOf(reportOf(northStar, claimsProven, ATTESTED), "22").status).toBe("enforced");
    expect(
      reportOf(northStar, undefined, ATTESTED).domains.every(
        (domain) => domain.status !== "proven" || FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      ),
    ).toBe(true);
    // The embedded invariant report still matches the standalone one with the same options.
    const standalone = crossDomainInvariants(northStar, undefined, ATTESTED);
    if (!standalone.ok) {
      throw new Error(standalone.code);
    }
    expect(canonicalJson(reportOf(northStar, undefined, ATTESTED).invariants)).toBe(
      canonicalJson(standalone.report),
    );
  });
});

describe("domainCoverage: resource-resilience attestation (domain 15)", () => {
  const ATTESTED = { attestations: { resourceResilience: { bound: true, verified: true } } };

  function reasonOf(report: CoverageReport, id: string): string | undefined {
    return report.invariants.invariants.find((outcome) => outcome.id === id)?.reason;
  }

  it("reads domain 15 as enforced and backed by resilience evidence, with no profile", () => {
    const report = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(report, "15")).toEqual({
      domainId: "15",
      slug: "resource-resilience",
      priority: "A",
      status: "enforced",
      backedBy: ["signed_resilience"],
    });
    expect(reasonOf(report, "resource_resilience_enforced")).toBe("verified_mechanism");

    // Only domain 15 moves; the quotas and bounds say nothing about any other domain.
    const plain = reportOf(northStar);
    expect(entryOf(plain, "15").status).toBe("not_enforced");
    expect(entryOf(plain, "15").backedBy).toEqual(["none"]);
    expect(reasonOf(plain, "resource_resilience_enforced")).toBe("partial_mechanism");
    for (const domain of DOMAIN_REGISTRY) {
      if (domain.id !== "15") {
        expect(entryOf(report, domain.id), domain.id).toEqual(entryOf(plain, domain.id));
      }
    }
    const withProfile = reportOf(northStar, profileOf(northStar), ATTESTED);
    expect(entryOf(withProfile, "15").backedBy).toEqual(["profile", "signed_resilience"]);
    expect(entryOf(withProfile, "15").status).toBe("enforced");
    expect(EVIDENCE_CODES).toContain("signed_resilience");
    expect(CROSS_DOMAIN_INVARIANT_IDS).toContain("resource_resilience_enforced");
  });

  it("keeps the attested mechanisms apart, in every direction", () => {
    const manifest = { bound: true, verified: true };
    const audit = { bound: true, verified: true };
    const resilience = { bound: true, verified: true };
    const identity = { bound: true, verified: true };

    const resilienceOnly = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(resilienceOnly, "15").status).toBe("enforced");
    expect(entryOf(resilienceOnly, "06").status).toBe("not_enforced");
    expect(entryOf(resilienceOnly, "22").status).toBe("not_enforced");
    expect(reasonOf(resilienceOnly, "untrusted_tool_not_executed")).toBe("partial_mechanism");
    expect(reasonOf(resilienceOnly, "audit_trail_integrity")).toBe("partial_mechanism");
    expect(entryOf(resilienceOnly, "05").status).toBe("not_enforced");

    // None of the other mechanisms vouches for quotas and bounds.
    for (const attestations of [
      { toolManifest: manifest },
      { auditIntegrity: audit },
      { identityIntegrity: identity },
    ]) {
      const report = reportOf(northStar, undefined, { attestations });
      expect(entryOf(report, "15").status, JSON.stringify(attestations)).toBe("not_enforced");
      expect(reasonOf(report, "resource_resilience_enforced")).toBe("partial_mechanism");
    }

    const all = reportOf(northStar, undefined, {
      attestations: {
        toolManifest: manifest,
        auditIntegrity: audit,
        resourceResilience: resilience,
        identityIntegrity: identity,
      },
    });
    expect(entryOf(all, "05").backedBy).toEqual(["signed_identity"]);
    expect(entryOf(all, "06").backedBy).toEqual(["signed_manifest"]);
    expect(entryOf(all, "15").backedBy).toEqual(["signed_resilience"]);
    expect(entryOf(all, "22").backedBy).toEqual(["signed_checkpoints"]);
  });

  it("attests only on a literal true, read from own data properties", () => {
    for (const resourceResilience of [
      { bound: true, verified: false },
      { bound: false, verified: true },
      { bound: false, verified: false },
    ]) {
      const report = reportOf(northStar, undefined, { attestations: { resourceResilience } });
      expect(entryOf(report, "15").status, JSON.stringify(resourceResilience)).toBe("not_enforced");
      expect(report.deployGate).toBe("clear");
    }
    for (const bad of ["true", 1, {}, [], null]) {
      expect(
        domainCoverage(northStar, undefined, {
          attestations: { resourceResilience: { bound: true, verified: bad } },
        }),
        JSON.stringify(bad),
      ).toEqual({
        ok: false,
        code: "invalid_options",
        path: "options.attestations.resourceResilience.verified",
      });
    }
    const attestation = { bound: true, verified: true };
    const inheriting = <T extends object>(proto: T): T => Object.create(proto) as T;
    const notAttestations: readonly unknown[] = [
      { resourceResilience: inheriting(attestation) },
      inheriting({ resourceResilience: attestation }),
      {
        resourceResilience: {
          bound: true,
          get verified(): boolean {
            return true;
          },
        },
      },
    ];
    for (const [index, attestations] of notAttestations.entries()) {
      const result = domainCoverage(northStar, undefined, { attestations });
      if (result.ok) {
        expect(entryOf(result.report, "15").status, String(index)).toBe("not_enforced");
      } else {
        expect(result.code, String(index)).toBe("invalid_options");
      }
    }
  });

  it("never lifts domain 15 to proven, and clears a mandatory requirement when attested", () => {
    const mandatory = {
      requirements: [{ id: "m-15", status: "specified", mandatory: true, traceId: "trace-15" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "15": mandatory }));
    expect(entryOf(blocked, "15").status).toBe("specified");
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "15" }]);

    const cleared = reportOf(northStar, profileOf(northStar, { "15": mandatory }), ATTESTED);
    expect(entryOf(cleared, "15").status).toBe("enforced");
    expect(cleared.deployGate).toBe("clear");
    // A platform invariant never gates on its own.
    expect(reportOf(northStar, undefined, ATTESTED).blockers).toEqual([]);
    expect(FORMALLY_VERIFIABLE_IDS).not.toContain("15");
    expect(
      reportOf(northStar, undefined, ATTESTED).domains.every(
        (domain) => domain.status !== "proven" || FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      ),
    ).toBe(true);
  });

  it("embeds the same invariant report a standalone call produces, byte for byte", () => {
    const standalone = crossDomainInvariants(northStar, undefined, ATTESTED);
    if (!standalone.ok) {
      throw new Error(standalone.code);
    }
    expect(canonicalJson(reportOf(northStar, undefined, ATTESTED).invariants)).toBe(
      canonicalJson(standalone.report),
    );
    const first = canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED));
    for (let run = 0; run < 5; run += 1) {
      expect(canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED))).toBe(first);
    }
  });
});

describe("domainCoverage: control-plane integrity attestation (domain 20)", () => {
  const ATTESTED = { attestations: { controlPlaneIntegrity: { bound: true, verified: true } } };

  function reasonOf(report: CoverageReport, id: string): string | undefined {
    return report.invariants.invariants.find((outcome) => outcome.id === id)?.reason;
  }

  it("reads domain 20 as enforced and backed by signed governance, with no profile", () => {
    const report = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(report, "20")).toEqual({
      domainId: "20",
      slug: "control-plane-policy-integrity",
      priority: "A",
      status: "enforced",
      backedBy: ["signed_governance"],
    });
    expect(reasonOf(report, "control_plane_integrity")).toBe("verified_mechanism");

    // Only domain 20 moves: operator identity says nothing about any other domain.
    const plain = reportOf(northStar);
    expect(entryOf(plain, "20").status).toBe("not_enforced");
    expect(entryOf(plain, "20").backedBy).toEqual(["none"]);
    expect(reasonOf(plain, "control_plane_integrity")).toBe("partial_mechanism");
    for (const domain of DOMAIN_REGISTRY) {
      if (domain.id !== "20") {
        expect(entryOf(report, domain.id), domain.id).toEqual(entryOf(plain, domain.id));
      }
    }
    const withProfile = reportOf(northStar, profileOf(northStar), ATTESTED);
    expect(entryOf(withProfile, "20").backedBy).toEqual(["profile", "signed_governance"]);
    expect(EVIDENCE_CODES).toContain("signed_governance");
    expect(CROSS_DOMAIN_INVARIANT_IDS).toContain("control_plane_integrity");
  });

  it("keeps the attested mechanisms apart, in every direction", () => {
    const flag = { bound: true, verified: true };
    const keys = [
      ["identityIntegrity", "05", "signed_identity"],
      ["toolManifest", "06", "signed_manifest"],
      ["resourceResilience", "15", "signed_resilience"],
      ["controlPlaneIntegrity", "20", "signed_governance"],
      ["auditIntegrity", "22", "signed_checkpoints"],
    ] as const;

    // Each attestation lifts its own domain and no other.
    for (const [key, domainId, evidence] of keys) {
      const report = reportOf(northStar, undefined, { attestations: { [key]: flag } });
      expect(entryOf(report, domainId).status, key).toBe("enforced");
      expect(entryOf(report, domainId).backedBy, key).toEqual([evidence]);
      for (const [, otherDomain] of keys.filter((entry) => entry[1] !== domainId)) {
        expect(entryOf(report, otherDomain).status, `${key} -> ${otherDomain}`).toBe(
          "not_enforced",
        );
      }
    }

    // All of them together: one mechanism, one evidence code, no sharing.
    const all = reportOf(northStar, undefined, {
      attestations: {
        identityIntegrity: flag,
        toolManifest: flag,
        resourceResilience: flag,
        controlPlaneIntegrity: flag,
        auditIntegrity: flag,
      },
    });
    expect(keys.map(([, domainId]) => entryOf(all, domainId).backedBy)).toEqual([
      ["signed_identity"],
      ["signed_manifest"],
      ["signed_resilience"],
      ["signed_governance"],
      ["signed_checkpoints"],
    ]);
  });

  it("attests only on a literal true, read from own data properties", () => {
    for (const controlPlaneIntegrity of [
      { bound: true, verified: false },
      { bound: false, verified: true },
      { bound: false, verified: false },
    ]) {
      const report = reportOf(northStar, undefined, { attestations: { controlPlaneIntegrity } });
      expect(entryOf(report, "20").status, JSON.stringify(controlPlaneIntegrity)).toBe(
        "not_enforced",
      );
      expect(report.deployGate).toBe("clear");
    }
    for (const bad of ["true", 1, {}, [], null]) {
      expect(
        domainCoverage(northStar, undefined, {
          attestations: { controlPlaneIntegrity: { bound: true, verified: bad } },
        }),
        JSON.stringify(bad),
      ).toEqual({
        ok: false,
        code: "invalid_options",
        path: "options.attestations.controlPlaneIntegrity.verified",
      });
    }
    const attestation = { bound: true, verified: true };
    const inheriting = <T extends object>(proto: T): T => Object.create(proto) as T;
    const notAttestations: readonly unknown[] = [
      { controlPlaneIntegrity: inheriting(attestation) },
      inheriting({ controlPlaneIntegrity: attestation }),
      {
        controlPlaneIntegrity: {
          bound: true,
          get verified(): boolean {
            return true;
          },
        },
      },
    ];
    for (const [index, attestations] of notAttestations.entries()) {
      const result = domainCoverage(northStar, undefined, { attestations });
      if (result.ok) {
        expect(entryOf(result.report, "20").status, String(index)).toBe("not_enforced");
      } else {
        expect(result.code, String(index)).toBe("invalid_options");
      }
    }
  });

  it("never lifts domain 20 to proven, and clears a mandatory requirement when attested", () => {
    const mandatory = {
      requirements: [{ id: "m-20", status: "specified", mandatory: true, traceId: "trace-20" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "20": mandatory }));
    expect(entryOf(blocked, "20").status).toBe("specified");
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "20" }]);

    const cleared = reportOf(northStar, profileOf(northStar, { "20": mandatory }), ATTESTED);
    expect(entryOf(cleared, "20").status).toBe("enforced");
    expect(cleared.deployGate).toBe("clear");
    expect(reportOf(northStar, undefined, ATTESTED).blockers).toEqual([]);
    expect(FORMALLY_VERIFIABLE_IDS).not.toContain("20");
    expect(
      reportOf(northStar, undefined, ATTESTED).domains.every(
        (domain) => domain.status !== "proven" || FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      ),
    ).toBe(true);
  });

  it("embeds the same invariant report a standalone call produces, byte for byte", () => {
    const standalone = crossDomainInvariants(northStar, undefined, ATTESTED);
    if (!standalone.ok) {
      throw new Error(standalone.code);
    }
    expect(canonicalJson(reportOf(northStar, undefined, ATTESTED).invariants)).toBe(
      canonicalJson(standalone.report),
    );
    const first = canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED));
    for (let run = 0; run < 5; run += 1) {
      expect(canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED))).toBe(first);
    }
  });
});

describe("domainCoverage: identity attestation (domain 05)", () => {
  const ATTESTED = { attestations: { identityIntegrity: { bound: true, verified: true } } };

  function reasonOf(report: CoverageReport, id: string): string | undefined {
    return report.invariants.invariants.find((outcome) => outcome.id === id)?.reason;
  }

  it("reads domain 05 as enforced and backed by signed identity, with no profile", () => {
    const report = reportOf(northStar, undefined, ATTESTED);
    expect(entryOf(report, "05")).toEqual({
      domainId: "05",
      slug: "identity-delegation",
      priority: "A",
      status: "enforced",
      backedBy: ["signed_identity"],
    });
    expect(reasonOf(report, "identity_integrity")).toBe("verified_mechanism");

    // Only domain 05 moves: a resolver in front of the PDP says nothing about any other domain.
    const plain = reportOf(northStar);
    expect(entryOf(plain, "05").status).toBe("not_enforced");
    expect(entryOf(plain, "05").backedBy).toEqual(["none"]);
    expect(reasonOf(plain, "identity_integrity")).toBe("partial_mechanism");
    for (const domain of DOMAIN_REGISTRY) {
      if (domain.id !== "05") {
        expect(entryOf(report, domain.id), domain.id).toEqual(entryOf(plain, domain.id));
      }
    }
    const withProfile = reportOf(northStar, profileOf(northStar), ATTESTED);
    expect(entryOf(withProfile, "05").backedBy).toEqual(["profile", "signed_identity"]);
    expect(EVIDENCE_CODES).toContain("signed_identity");
    expect(CROSS_DOMAIN_INVARIANT_IDS).toContain("identity_integrity");
  });

  it("keeps the five attested mechanisms apart, in every direction", () => {
    const flag = { bound: true, verified: true };
    const keys = [
      ["identityIntegrity", "05", "signed_identity"],
      ["toolManifest", "06", "signed_manifest"],
      ["resourceResilience", "15", "signed_resilience"],
      ["controlPlaneIntegrity", "20", "signed_governance"],
      ["auditIntegrity", "22", "signed_checkpoints"],
    ] as const;

    // Each attestation lifts its own domain and no other: all twenty ordered pairs.
    for (const [key, domainId, evidence] of keys) {
      const report = reportOf(northStar, undefined, { attestations: { [key]: flag } });
      expect(entryOf(report, domainId).status, key).toBe("enforced");
      expect(entryOf(report, domainId).backedBy, key).toEqual([evidence]);
      for (const [, otherDomain] of keys.filter((entry) => entry[1] !== domainId)) {
        expect(entryOf(report, otherDomain).status, `${key} -> ${otherDomain}`).toBe(
          "not_enforced",
        );
        expect(entryOf(report, otherDomain).backedBy, `${key} -> ${otherDomain}`).toEqual(["none"]);
      }
    }

    // All five together: five mechanisms, five distinct evidence codes.
    const all = reportOf(northStar, undefined, {
      attestations: {
        identityIntegrity: flag,
        toolManifest: flag,
        resourceResilience: flag,
        controlPlaneIntegrity: flag,
        auditIntegrity: flag,
      },
    });
    expect(keys.map(([, domainId]) => entryOf(all, domainId).backedBy)).toEqual([
      ["signed_identity"],
      ["signed_manifest"],
      ["signed_resilience"],
      ["signed_governance"],
      ["signed_checkpoints"],
    ]);
    expect(new Set(keys.map(([, , evidence]) => evidence)).size).toBe(keys.length);
  });

  it("attests only on a literal true, read from own data properties", () => {
    for (const identityIntegrity of [
      { bound: true, verified: false },
      { bound: false, verified: true },
      { bound: false, verified: false },
    ]) {
      const report = reportOf(northStar, undefined, { attestations: { identityIntegrity } });
      expect(entryOf(report, "05").status, JSON.stringify(identityIntegrity)).toBe("not_enforced");
      expect(report.deployGate).toBe("clear");
    }
    for (const bad of ["true", 1, {}, [], null]) {
      expect(
        domainCoverage(northStar, undefined, {
          attestations: { identityIntegrity: { bound: true, verified: bad } },
        }),
        JSON.stringify(bad),
      ).toEqual({
        ok: false,
        code: "invalid_options",
        path: "options.attestations.identityIntegrity.verified",
      });
    }
    const attestation = { bound: true, verified: true };
    const inheriting = <T extends object>(proto: T): T => Object.create(proto) as T;
    const notAttestations: readonly unknown[] = [
      { identityIntegrity: inheriting(attestation) },
      inheriting({ identityIntegrity: attestation }),
      {
        identityIntegrity: {
          bound: true,
          get verified(): boolean {
            return true;
          },
        },
      },
    ];
    for (const [index, attestations] of notAttestations.entries()) {
      const result = domainCoverage(northStar, undefined, { attestations });
      if (result.ok) {
        expect(entryOf(result.report, "05").status, String(index)).toBe("not_enforced");
      } else {
        expect(result.code, String(index)).toBe("invalid_options");
      }
    }
  });

  it("never lifts domain 05 to proven, and clears a mandatory requirement when attested", () => {
    const mandatory = {
      requirements: [{ id: "m-05", status: "specified", mandatory: true, traceId: "trace-05" }],
    };
    const blocked = reportOf(northStar, profileOf(northStar, { "05": mandatory }));
    expect(entryOf(blocked, "05").status).toBe("specified");
    expect(blocked.deployGate).toBe("blocked");
    expect(blocked.blockers).toEqual([{ reason: "mandatory_requirement_unmet", domainId: "05" }]);

    const cleared = reportOf(northStar, profileOf(northStar, { "05": mandatory }), ATTESTED);
    expect(entryOf(cleared, "05").status).toBe("enforced");
    expect(cleared.deployGate).toBe("clear");
    expect(reportOf(northStar, undefined, ATTESTED).blockers).toEqual([]);
    // 05 is not formally verifiable: a written resolver is a mechanism, not a proof.
    expect(FORMALLY_VERIFIABLE_IDS).not.toContain("05");
    expect(
      reportOf(northStar, undefined, ATTESTED).domains.every(
        (domain) => domain.status !== "proven" || FORMALLY_VERIFIABLE_IDS.includes(domain.domainId),
      ),
    ).toBe(true);
  });

  it("embeds the same invariant report a standalone call produces, byte for byte", () => {
    const standalone = crossDomainInvariants(northStar, undefined, ATTESTED);
    if (!standalone.ok) {
      throw new Error(standalone.code);
    }
    expect(canonicalJson(reportOf(northStar, undefined, ATTESTED).invariants)).toBe(
      canonicalJson(standalone.report),
    );
    const first = canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED));
    for (let run = 0; run < 5; run += 1) {
      expect(canonicalJson(reportOf(northStar, profileOf(northStar), ATTESTED))).toBe(first);
    }
  });
});
