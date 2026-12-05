import { contentId, deepFreeze } from "./canonical";
import { crossLayerCheck } from "./cross-layer";
import {
  bindProfile,
  type CrossDomainInvariantId,
  CROSS_DOMAIN_INVARIANTS,
  evaluateInvariants,
  type InvariantReport,
  type InvariantSettings,
  parseInvariantOptions,
} from "./cross-domain";
import { type DomainStatus, profileStatusOf, type SecurityProfile } from "./domain-contract";
import {
  DOMAIN_REGISTRY,
  type DomainId,
  type DomainPriority,
  isFormallyVerifiable,
  REGISTRY_ID,
} from "./domains";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import type { ConsistencyReport, LayerName, RuleEnforcement, SecurityPolicyIR } from "./types";
import { validateIR } from "./validate";

/**
 * Domain coverage: for each of the 25 domains, what this deployment has — derived, not believed.
 *
 * The four built layers (01-04) are judged by re-deriving them from the IR and re-running
 * `crossLayerCheck`, the way the passport's verifier judges a producer: recorded layers are not
 * accepted. Domains 01 and 04 additionally need their cross-domain invariant proven, so a policy
 * that is faithfully enforced but lets privileges escalate reads `enforced`, never `proven`.
 * Domains 05-25 carry exactly what the profile claims, capped below `proven`: a declaration is
 * labelled as one in `backedBy` and is never promoted.
 *
 * The gate blocks a release when a priority-A domain has an unmet mandatory requirement, or when
 * a cross-domain invariant is refuted — a proven violation may not ship.
 */

export const COVERAGE_VERSION = "coverage-v1";

/** Where a domain's status came from. Fixed codes: the report carries no prose. */
export const EVIDENCE_CODES = [
  "cross_layer",
  "proof_effective_rights_subset_user",
  "proof_forbidden_flow_unreachable",
  /** A tool manifest the caller reports having bound to this deployment and verified. */
  "signed_manifest",
  /** Signed audit checkpoints the caller reports having compared against this chain. */
  "signed_checkpoints",
  /** Quotas, per-method admission bounds and recovery the caller reports having exercised. */
  "signed_resilience",
  /** Operator identity with MFA and RBAC, and a signed register of policy versions. */
  "signed_governance",
  /** Ed25519 agent identity bound to this server, resolved before the policy is consulted. */
  "signed_identity",
  "profile",
  "none",
] as const;

export type EvidenceCode = (typeof EVIDENCE_CODES)[number];

export type DomainCoverage = {
  readonly domainId: DomainId;
  readonly slug: string;
  readonly priority: DomainPriority;
  readonly status: DomainStatus;
  readonly backedBy: readonly EvidenceCode[];
};

export const GATE_REASONS = [
  "layer_not_enforced",
  "mandatory_requirement_unmet",
  "invariant_refuted",
  "invariant_undecided",
] as const;

export type GateReason = (typeof GATE_REASONS)[number];

export type Blocker =
  /** A built layer deviates from the IR, or could not be checked at all. */
  | { readonly reason: "layer_not_enforced"; readonly domainId: DomainId }
  | { readonly reason: "mandatory_requirement_unmet"; readonly domainId: DomainId }
  | {
      readonly reason: "invariant_refuted" | "invariant_undecided";
      readonly invariant: CrossDomainInvariantId;
      readonly domainIds: readonly DomainId[];
    };

export type CoverageReport = {
  readonly version: typeof COVERAGE_VERSION;
  readonly registryId: string;
  readonly irId: string;
  /** In registry order: all 25 domains, always. */
  readonly domains: readonly DomainCoverage[];
  readonly invariants: InvariantReport;
  readonly byStatus: Readonly<Record<DomainStatus, number>>;
  readonly byPriority: Readonly<Record<DomainPriority, Readonly<Record<DomainStatus, number>>>>;
  readonly deployGate: "clear" | "blocked";
  readonly blockers: readonly Blocker[];
};

export type CoverageErrorCode =
  "invalid_ir" | "invalid_profile" | "invalid_options" | "coverage_error";

export type CoverageFailure = {
  readonly ok: false;
  readonly code: CoverageErrorCode;
  readonly path: string;
};

export type CoverageResult =
  { readonly ok: true; readonly report: CoverageReport } | CoverageFailure;

// --- Layer verdicts -----------------------------------------------------------------------------

const LAYER_OF: ReadonlyMap<DomainId, LayerName> = new Map<DomainId, LayerName>([
  ["01", "cedar"],
  ["02", "database"],
  ["03", "network"],
  ["04", "dataflow"],
]);

/** Which invariant a layer domain must also have proven before it may read `proven`. */
const INVARIANT_GATE: ReadonlyMap<DomainId, CrossDomainInvariantId> = new Map([
  ["01", "effective_rights_subset_user"],
  ["04", "forbidden_flow_unreachable"],
]);

/**
 * Which invariant's attested mechanism backs a domain this package cannot derive. Domain 06 is
 * closed by the server factory plus a signed tool manifest, neither of which lives here, so the
 * caller that verified the manifest attests to it and the domain reads `enforced` — never
 * `proven`, which `isFormallyVerifiable` reserves for the four layers.
 */
const ATTESTED_BY: ReadonlyMap<DomainId, CrossDomainInvariantId> = new Map([
  ["06", "untrusted_tool_not_executed"],
  ["15", "resource_resilience_enforced"],
  ["20", "control_plane_integrity"],
  ["22", "audit_trail_integrity"],
  ["05", "identity_integrity"],
]);

/** Each attested domain names its own evidence, so two mechanisms never share one code. */
const ATTESTED_EVIDENCE: ReadonlyMap<CrossDomainInvariantId, EvidenceCode> = new Map([
  ["untrusted_tool_not_executed", "signed_manifest"],
  ["audit_trail_integrity", "signed_checkpoints"],
  ["resource_resilience_enforced", "signed_resilience"],
  ["control_plane_integrity", "signed_governance"],
  ["identity_integrity", "signed_identity"],
]);

const EVIDENCE_OF: ReadonlyMap<CrossDomainInvariantId, EvidenceCode> = new Map([
  ["effective_rights_subset_user", "proof_effective_rights_subset_user"],
  ["forbidden_flow_unreachable", "proof_forbidden_flow_unreachable"],
]);

/**
 * `exact` — the layer is the IR's complete projection; `incomplete` — it is a faithful but
 * partial projection (facts it cannot see, or a deny it cannot enforce soundly); `unsound` — the
 * check found a deviation on this layer, or could not run at all.
 */
type LayerVerdict = "exact" | "incomplete" | "unsound";

function levelOf(row: RuleEnforcement, layer: LayerName): string {
  switch (layer) {
    case "cedar":
      return row.cedar;
    case "database":
      return row.database;
    case "network":
      return row.network;
    default:
      return row.dataFlow;
  }
}

/**
 * Judged per layer, not by the global `consistent` flag: findings carry their layer, so a
 * deviation in the database does not take the network layer down with it. A finding tagged `ir`
 * means the check itself is void, and nothing is certified.
 */
function layerVerdict(report: ConsistencyReport, layer: LayerName): LayerVerdict {
  if (report.findings.some((finding) => finding.layer === layer || finding.layer === "ir")) {
    return "unsound";
  }
  if (report.enforcement.length === 0) {
    // No rule to project: the layer is trivially faithful, and nothing has been proven about it.
    // A vacuous win is not a proof.
    return "incomplete";
  }
  return report.enforcement.every((row) => {
    const level = levelOf(row, layer);
    return level === "full" || level === "not_applicable";
  })
    ? "exact"
    : "incomplete";
}

// --- Derivation ---------------------------------------------------------------------------------

type Derived = { readonly status: DomainStatus; readonly backedBy: readonly EvidenceCode[] };

function deriveLayerDomain(
  domainId: DomainId,
  verdict: LayerVerdict,
  invariants: InvariantReport,
): Derived {
  const gate = INVARIANT_GATE.get(domainId);
  const evidence = gate === undefined ? undefined : EVIDENCE_OF.get(gate);
  const backedBy: readonly EvidenceCode[] =
    evidence === undefined ? ["cross_layer"] : ["cross_layer", evidence];
  if (verdict === "unsound") {
    return { status: "not_enforced", backedBy };
  }
  if (gate === undefined) {
    return { status: verdict === "exact" ? "proven" : "enforced", backedBy };
  }
  const outcome = invariants.invariants.find((entry) => entry.id === gate);
  const proven = verdict === "exact" && outcome?.status === "proven";
  return { status: proven ? "proven" : "enforced", backedBy };
}

/** The evidence code of a domain's attested mechanism, when the invariant reports it verified. */
function attestedEvidence(
  domainId: DomainId,
  invariants: InvariantReport,
): EvidenceCode | undefined {
  const invariant = ATTESTED_BY.get(domainId);
  if (invariant === undefined) {
    return undefined;
  }
  const verified = invariants.invariants.some(
    (outcome) => outcome.id === invariant && outcome.reason === "verified_mechanism",
  );
  return verified ? ATTESTED_EVIDENCE.get(invariant) : undefined;
}

function deriveDeclaredDomain(
  domainId: DomainId,
  profile: SecurityProfile | undefined,
  invariants: InvariantReport,
): Derived {
  const entry = profile?.domains.find((domain) => domain.domainId === domainId);
  const evidence = attestedEvidence(domainId, invariants);
  if (entry === undefined) {
    // An attestation is evidence the caller presents, not a claim the profile makes, so it stands
    // on its own — and stops at `enforced`, because this package checked nothing itself.
    return evidence === undefined
      ? { status: "not_enforced", backedBy: ["none"] }
      : { status: "enforced", backedBy: [evidence] };
  }
  const claimed = profileStatusOf(entry);
  // Honest status, a second time: `validateProfile` already refuses `proven` outside the formally
  // verifiable domains, and the report that a regulator reads refuses to print it as well.
  const status: DomainStatus =
    claimed === "proven" && !isFormallyVerifiable(domainId) ? "enforced" : claimed;
  if (evidence === undefined) {
    return { status, backedBy: ["profile"] };
  }
  // Evidence outranks a weaker claim about the same domain, the way a derived layer outranks the
  // profile entirely; it never outranks `enforced`.
  return {
    status: status === "not_enforced" || status === "specified" ? "enforced" : status,
    backedBy: ["profile", evidence],
  };
}

function blockersOf(
  domains: readonly DomainCoverage[],
  profile: SecurityProfile | undefined,
  invariants: InvariantReport,
): readonly Blocker[] {
  const blockers: Blocker[] = [];
  for (const domain of domains) {
    if (domain.priority !== "A") {
      continue;
    }
    // A built layer that deviates from the IR blocks on its own: its status is derived evidence,
    // so no declaration is needed to know it is broken.
    if (LAYER_OF.has(domain.domainId) && domain.status === "not_enforced") {
      blockers.push({ reason: "layer_not_enforced", domainId: domain.domainId });
      continue;
    }
    const entry = profile?.domains.find((candidate) => candidate.domainId === domain.domainId);
    const mandatory = entry?.requirements.some((requirement) => requirement.mandatory) ?? false;
    if (mandatory && domain.status !== "enforced" && domain.status !== "proven") {
      blockers.push({ reason: "mandatory_requirement_unmet", domainId: domain.domainId });
    }
  }
  for (const invariant of CROSS_DOMAIN_INVARIANTS) {
    const outcome = invariants.invariants.find((entry) => entry.id === invariant.id);
    if (outcome === undefined || invariant.method !== "proof") {
      continue;
    }
    // A refuted statement is a proven violation. An undecided one — an exhausted budget, an
    // abstraction too large, a prover that did not answer — is no better for a release decision:
    // the check that would have cleared it did not run, so the gate stays closed. Only `vacuous`
    // (there was nothing to prove) passes.
    const undecided =
      outcome.status === "unknown" &&
      outcome.reason !== undefined &&
      outcome.reason !== "not_declared" &&
      outcome.reason !== "vacuous";
    if (outcome.status === "refuted" || undecided) {
      blockers.push({
        reason: outcome.status === "refuted" ? "invariant_refuted" : "invariant_undecided",
        invariant: invariant.id,
        domainIds: invariant.domainIds,
      });
    }
  }
  return blockers;
}

function tally(domains: readonly DomainCoverage[]): Readonly<Record<DomainStatus, number>> {
  const count = (status: DomainStatus): number =>
    domains.filter((domain) => domain.status === status).length;
  return {
    not_enforced: count("not_enforced"),
    specified: count("specified"),
    enforced: count("enforced"),
    proven: count("proven"),
  };
}

// --- Entry point --------------------------------------------------------------------------------

function layersOf(ir: SecurityPolicyIR): ConsistencyReport | undefined {
  const cedar = cedarLowering.lower(ir);
  const database = databaseLowering.lower(ir);
  const network = networkLowering.lower(ir);
  const dataFlow = dataFlowLowering.lower(ir);
  if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
    return undefined;
  }
  return crossLayerCheck(ir, {
    cedar: cedar.output,
    database: database.output,
    network: network.output,
    dataFlow: dataFlow.output,
  });
}

function build(
  ir: SecurityPolicyIR,
  profile: SecurityProfile | undefined,
  settings: InvariantSettings,
): CoverageReport {
  const consistency = layersOf(ir);
  const invariants = evaluateInvariants(ir, profile, settings);
  const domains = DOMAIN_REGISTRY.map((domain): DomainCoverage => {
    const layer = LAYER_OF.get(domain.id);
    const derived =
      layer === undefined
        ? deriveDeclaredDomain(domain.id, profile, invariants)
        : deriveLayerDomain(
            domain.id,
            consistency === undefined ? "unsound" : layerVerdict(consistency, layer),
            invariants,
          );
    return {
      domainId: domain.id,
      slug: domain.slug,
      priority: domain.priority,
      status: derived.status,
      backedBy: derived.backedBy,
    };
  });
  const blockers = blockersOf(domains, profile, invariants);
  const byPriority = {
    A: tally(domains.filter((domain) => domain.priority === "A")),
    B: tally(domains.filter((domain) => domain.priority === "B")),
    C: tally(domains.filter((domain) => domain.priority === "C")),
  };
  return deepFreeze({
    version: COVERAGE_VERSION,
    registryId: REGISTRY_ID,
    irId: contentId("ir", ir),
    domains,
    invariants,
    byStatus: tally(domains),
    byPriority,
    deployGate: blockers.length === 0 ? "clear" : "blocked",
    blockers,
  });
}

/**
 * Coverage of the 25 domains for an untrusted IR, with an optional profile for the domains this
 * package cannot verify. Never throws: invalid input is a fixed code with a value-free path.
 */
export function domainCoverage(ir: unknown, profile?: unknown, options?: unknown): CoverageResult {
  try {
    const validated = validateIR(ir);
    if (!validated.ok) {
      return { ok: false, code: "invalid_ir", path: validated.path };
    }
    const parsedOptions = parseInvariantOptions(options);
    if (!parsedOptions.ok) {
      return parsedOptions;
    }
    if (profile === undefined) {
      return { ok: true, report: build(validated.ir, undefined, parsedOptions) };
    }
    const parsedProfile = bindProfile(profile, validated.ir);
    if (!parsedProfile.ok) {
      return parsedProfile;
    }
    return {
      ok: true,
      report: build(validated.ir, parsedProfile.profile, parsedOptions),
    };
  } catch {
    return { ok: false, code: "coverage_error", path: "coverage" };
  }
}
