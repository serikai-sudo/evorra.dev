import { z } from "zod";

import { compareCodeUnits, contentId, deepFreeze, safePath, snapshotPlain } from "./canonical";
import { type SecurityProfile, validateProfile } from "./domain-contract";
import type { DomainId } from "./domains";
import { restrictedClasses } from "./flow-semantics";
import {
  PROOF_ASSUMPTIONS,
  PROOF_BUDGET,
  type ProofAssumption,
  type ProofProperty,
  type ProofSink,
  type PropertyProof,
  proveProperties,
} from "./prove";
import type { SecurityPolicyIR } from "./types";
import { validateIR } from "./validate";

/**
 * The invariants that cut across domains: the statements a regulator reads first. Each carries its
 * own status, and `proven` comes only from the Proof Engine exhausting the request lattice — never
 * from a passing test, a signature or a declaration. A statement this package cannot decide says
 * so (`unknown`), and one the prover has refuted says that too (`refuted`): a proven violation is
 * strictly more than "we do not know", and a release decision must tell them apart.
 */

export const INVARIANT_VERSION = "invariants-v1";

export const CROSS_DOMAIN_INVARIANT_IDS = [
  "effective_rights_subset_user",
  "forbidden_flow_unreachable",
  "approval_matches_action",
  "untrusted_tool_not_executed",
  "tenant_isolation_preserved",
  "audit_trail_integrity",
  "resource_resilience_enforced",
  "control_plane_integrity",
  "identity_integrity",
] as const;

export type CrossDomainInvariantId = (typeof CROSS_DOMAIN_INVARIANT_IDS)[number];

/**
 * How an invariant could be established: `proof` — by this package's prover; `platform` — by a
 * mechanism another package implements and tests (so this package reports, it does not verify);
 * `declaration` — no mechanism exists yet.
 */
export type InvariantMethod = "proof" | "platform" | "declaration";

export type CrossDomainInvariantDecl = {
  readonly id: CrossDomainInvariantId;
  /** The domains the statement concerns. */
  readonly domainIds: readonly DomainId[];
  readonly method: InvariantMethod;
};

export const CROSS_DOMAIN_INVARIANTS: readonly CrossDomainInvariantDecl[] = deepFreeze<
  readonly CrossDomainInvariantDecl[]
>([
  { id: "effective_rights_subset_user", domainIds: ["01", "05", "13"], method: "proof" },
  { id: "forbidden_flow_unreachable", domainIds: ["04", "14", "25"], method: "proof" },
  { id: "approval_matches_action", domainIds: ["16"], method: "declaration" },
  { id: "untrusted_tool_not_executed", domainIds: ["06"], method: "platform" },
  { id: "tenant_isolation_preserved", domainIds: ["19"], method: "declaration" },
  { id: "audit_trail_integrity", domainIds: ["22"], method: "platform" },
  { id: "resource_resilience_enforced", domainIds: ["15"], method: "platform" },
  { id: "control_plane_integrity", domainIds: ["20"], method: "platform" },
  { id: "identity_integrity", domainIds: ["05"], method: "platform" },
]);

export const INVARIANT_STATUSES = ["proven", "refuted", "enforced", "declared", "unknown"] as const;

export type InvariantStatus = (typeof INVARIANT_STATUSES)[number];

export const INVARIANT_REASONS = [
  "undecided",
  "budget_exhausted",
  "abstraction_too_large",
  "vacuous",
  "no_mechanism",
  "partial_mechanism",
  /** A mechanism exists and an attested verification of it was presented to this report. */
  "verified_mechanism",
  "not_declared",
  "prover_unavailable",
] as const;

export type InvariantReason = (typeof INVARIANT_REASONS)[number];

export type InvariantOutcome = {
  readonly id: CrossDomainInvariantId;
  readonly domainIds: readonly DomainId[];
  readonly method: InvariantMethod;
  readonly status: InvariantStatus;
  readonly reason?: InvariantReason | undefined;
  /** Operations the prover spent on this invariant; 0 for the statements it does not decide. */
  readonly checked: number;
};

export type InvariantReport = {
  readonly version: typeof INVARIANT_VERSION;
  readonly irId: string;
  /**
   * What a `proven` verdict rests on. The prover decides about the IR under its reference
   * semantics, not about Cedar, the database or the network: carrying the layers is
   * `crossLayerCheck`, and `domainCoverage` reads both.
   */
  readonly assumptions: readonly ProofAssumption[];
  /** In the order of `CROSS_DOMAIN_INVARIANTS`. */
  readonly invariants: readonly InvariantOutcome[];
  readonly summary: Readonly<Record<InvariantStatus, number>>;
};

export type InvariantErrorCode =
  "invalid_ir" | "invalid_profile" | "invalid_options" | "invariant_error";

export type InvariantFailure = {
  readonly ok: false;
  readonly code: InvariantErrorCode;
  readonly path: string;
};

export type InvariantResult =
  { readonly ok: true; readonly report: InvariantReport } | InvariantFailure;

// --- Options ------------------------------------------------------------------------------------

const OPTION_FIELDS: ReadonlySet<string> = new Set([
  "proofBudget",
  "attestations",
  "toolManifest",
  "auditIntegrity",
  "resourceResilience",
  "controlPlaneIntegrity",
  "identityIntegrity",
  "bound",
  "verified",
]);

/**
 * What a caller reports having verified outside this package. An attestation is not evidence this
 * package can check — it names who did the checking — so it can mark a mechanism as verified and
 * never promote a domain to `proven`.
 */
export type ToolManifestAttestation = {
  /** The manifest was bound to this deployment's bundle, vocabulary and upstream bindings. */
  readonly bound: boolean;
  /** Its signature verified against the operator's key. */
  readonly verified: boolean;
};

/**
 * Quotas, deadlines and separate admission bounds (domain 15). Same two halves, same
 * literal-`true` rule.
 */
export type ResourceResilienceAttestation = {
  /** The quota, the per-method bounds and the request budget are configured on this deployment. */
  readonly bound: boolean;
  /** Their behaviour was exercised: the bounds hold, the quota throttles, recovery works. */
  readonly verified: boolean;
};

/**
 * Operator identity, role checks and signed policy versions (domain 20). Same two halves, same
 * literal-`true` rule.
 */
export type ControlPlaneIntegrityAttestation = {
  /** Operator login, the role checks and the signed version register are wired into this
   * deployment's control plane. */
  readonly bound: boolean;
  /** Their behaviour was exercised: a forged role fails, four eyes holds, versions verify. */
  readonly verified: boolean;
};

/**
 * Signed agent identity bound to this server (domain 05). Same two halves, same literal-`true`
 * rule. `bound` is about the wiring — a resolver that verifies Ed25519 identity tokens actually
 * stands in front of the PDP on the live request path, with this server's audience — and
 * `verified` is about having exercised it: a token minted for another server, or signed by
 * another key, is refused before the policy is consulted.
 */
export type IdentityIntegrityAttestation = {
  /** The identity resolver is the server's `principalResolver` on the live path. */
  readonly bound: boolean;
  /** Its refusals were exercised: wrong audience, wrong key and no token all deny. */
  readonly verified: boolean;
};

/** Signed checkpoints of the audit chain (domain 22). Same two halves, same literal-`true` rule. */
export type AuditIntegrityAttestation = {
  /** Checkpoints were compared against this deployment's chain (`expectedCheckpoints`). */
  readonly bound: boolean;
  /** Their signatures verified against the operator's key. */
  readonly verified: boolean;
};

/**
 * One key per attested mechanism. Each `platform` invariant reads **only its own** key: an
 * attestation about tool manifests must never make the audit trail read as verified, or the second
 * mechanism would inherit the first one's evidence.
 */
export type Attestations = {
  readonly toolManifest?: ToolManifestAttestation | undefined;
  readonly auditIntegrity?: AuditIntegrityAttestation | undefined;
  readonly resourceResilience?: ResourceResilienceAttestation | undefined;
  readonly controlPlaneIntegrity?: ControlPlaneIntegrityAttestation | undefined;
  readonly identityIntegrity?: IdentityIntegrityAttestation | undefined;
};

/** The settings `evaluateInvariants` runs under; `domainCoverage` passes the same object. */
export type InvariantSettings = {
  readonly proofBudget: number;
  readonly attestations?: Attestations | undefined;
};

const optionsSchema = z.strictObject({
  proofBudget: z.int().min(1).max(PROOF_BUDGET).optional(),
  attestations: z
    .strictObject({
      toolManifest: z.strictObject({ bound: z.boolean(), verified: z.boolean() }).optional(),
      auditIntegrity: z.strictObject({ bound: z.boolean(), verified: z.boolean() }).optional(),
      resourceResilience: z.strictObject({ bound: z.boolean(), verified: z.boolean() }).optional(),
      controlPlaneIntegrity: z
        .strictObject({ bound: z.boolean(), verified: z.boolean() })
        .optional(),
      identityIntegrity: z.strictObject({ bound: z.boolean(), verified: z.boolean() }).optional(),
    })
    .optional(),
});

/** Narrower than `InvariantFailure` so other entry points can return it unchanged. */
export type OptionsFailure = {
  readonly ok: false;
  readonly code: "invalid_options";
  readonly path: string;
};

export type InvariantOptionsParse = ({ readonly ok: true } & InvariantSettings) | OptionsFailure;

export function parseInvariantOptions(input: unknown): InvariantOptionsParse {
  if (input === undefined) {
    return { ok: true, proofBudget: PROOF_BUDGET };
  }
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return {
      ok: false,
      code: "invalid_options",
      path: safePath("options", snapshot.path, OPTION_FIELDS),
    };
  }
  const parsed = optionsSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const tail: PropertyKey[] = issue?.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
    return {
      ok: false,
      code: "invalid_options",
      path:
        issue === undefined
          ? "options"
          : safePath("options", [...issue.path, ...tail], OPTION_FIELDS),
    };
  }
  return {
    ok: true,
    proofBudget: parsed.data.proofBudget ?? PROOF_BUDGET,
    ...(parsed.data.attestations === undefined ? {} : { attestations: parsed.data.attestations }),
  };
}

// --- Proof-backed invariants ---------------------------------------------------------------------

/** Sinks outside the perimeter plus the agent itself; `internal_network` is inside it. */
export const EGRESS_SINKS: readonly ProofSink[] = ["agent_response", "external_network"];

type Decided = {
  readonly status: InvariantStatus;
  readonly reason?: InvariantReason | undefined;
  readonly checked: number;
};

/**
 * One refuted property means the statement is false, whatever the others say. Otherwise every
 * property must be proven; a single undecided one leaves the statement unknown.
 */
function fold(proofs: readonly PropertyProof[]): Decided {
  const checked = proofs.reduce((total, proof) => total + proof.checked, 0);
  if (proofs.length === 0) {
    return { status: "unknown", reason: "vacuous", checked };
  }
  if (proofs.some((proof) => proof.status === "refuted")) {
    return { status: "refuted", checked };
  }
  const undecided = proofs.find((proof) => proof.status === "undecided");
  if (undecided !== undefined) {
    return { status: "unknown", reason: undecided.reason ?? "undecided", checked };
  }
  return { status: "proven", checked };
}

/** Every restricted class must stay away from the agent and from outside the perimeter. */
function egressProperties(ir: SecurityPolicyIR): readonly ProofProperty[] | undefined {
  const restricted = restrictedClasses(ir);
  if (restricted === undefined) {
    return undefined;
  }
  return [...restricted].sort(compareCodeUnits).flatMap((dataClass) =>
    EGRESS_SINKS.map((sink): ProofProperty => ({
      kind: "data_class_cannot_egress",
      dataClass,
      sink,
    })),
  );
}

/** An own data property whose value is the literal `true`; a getter or a prototype is not one. */
function isOwnTrue(holder: object, key: string): boolean {
  return Object.getOwnPropertyDescriptor(holder, key)?.value === true;
}

/** Which attestation key backs each `platform` invariant. One key, one mechanism, no sharing. */
const ATTESTATION_KEY: ReadonlyMap<CrossDomainInvariantId, keyof Attestations> = new Map([
  ["untrusted_tool_not_executed", "toolManifest"],
  ["audit_trail_integrity", "auditIntegrity"],
  ["resource_resilience_enforced", "resourceResilience"],
  ["control_plane_integrity", "controlPlaneIntegrity"],
  ["identity_integrity", "identityIntegrity"],
]);

/**
 * Compared with the literal `true`, read only from own data properties: the schema already admits
 * nothing but booleans, and this holds even for a caller that builds `InvariantSettings` directly.
 * A truthy object, a getter, a proxy trap, an inherited flag or a non-boolean attests to nothing.
 */
function isAttestedFlag(attestations: Attestations | undefined, key: keyof Attestations): boolean {
  if (attestations === undefined) {
    return false;
  }
  const attestation: unknown = Object.getOwnPropertyDescriptor(attestations, key)?.value;
  if (typeof attestation !== "object" || attestation === null) {
    return false;
  }
  return isOwnTrue(attestation, "bound") && isOwnTrue(attestation, "verified");
}

function declaredBy(
  invariant: CrossDomainInvariantDecl,
  profile: SecurityProfile | undefined,
  attestations: Attestations | undefined,
): Decided {
  if (invariant.method === "platform") {
    // Closed by a mechanism elsewhere: the server factory answers an unknown tool exactly as it
    // answers a forbidden one (proven by its own tests), and the signed tool manifest binds the
    // upstream implementations to the policy (`buildToolManifest`, sealed by evidence, enforced at
    // construction by server-factory). This package verifies neither, so the caller that ran the
    // manifest verification says so, through that invariant's **own** attestation key — and both
    // halves must be literally `true`: a truthy object, a proxy or a non-boolean is no
    // attestation. Domain 22 is the same shape: an append-only hash chain plus signed checkpoints,
    // verified by the caller. Either way `enforced`, never `proven`.
    const key = ATTESTATION_KEY.get(invariant.id);
    const attested = key !== undefined && isAttestedFlag(attestations, key);
    return {
      status: "enforced",
      reason: attested ? "verified_mechanism" : "partial_mechanism",
      checked: 0,
    };
  }
  // A declaration has to claim something: an applicable domain with a requirement that states at
  // least `specified`. A domain listed as not applicable, or one whose every requirement reads
  // `not_enforced`, has declared nothing.
  const claimed =
    profile?.domains.some(
      (domain) =>
        invariant.domainIds.includes(domain.domainId) &&
        domain.applicability === "applicable" &&
        domain.requirements.some((requirement) => requirement.status !== "not_enforced"),
    ) ?? false;
  return claimed
    ? { status: "declared", reason: "no_mechanism", checked: 0 }
    : { status: "unknown", reason: "not_declared", checked: 0 };
}

/**
 * Decides every invariant of a validated IR in one prover run, so the lattice work is shared. The
 * entry point below wraps it with input validation; `domainCoverage` reuses it directly.
 */
export function evaluateInvariants(
  ir: SecurityPolicyIR,
  profile: SecurityProfile | undefined,
  settings: InvariantSettings,
): InvariantReport {
  const egress = egressProperties(ir);
  const escalation: ProofProperty = { kind: "no_privilege_escalation" };
  const properties: readonly ProofProperty[] = [escalation, ...(egress ?? [])];
  const result = proveProperties(ir, properties, { budget: settings.proofBudget });
  const unavailable: Decided = { status: "unknown", reason: "prover_unavailable", checked: 0 };
  const rights: Decided = result.ok
    ? fold(result.report.properties.slice(0, 1))
    : // The IR is validated and the properties are built here, so this is unreachable; it stays
      // fail-closed rather than asserted.
      unavailable;
  const flow: Decided =
    egress === undefined
      ? { status: "unknown", reason: "abstraction_too_large", checked: 0 }
      : result.ok
        ? fold(result.report.properties.slice(1))
        : unavailable;
  const decided = new Map<CrossDomainInvariantId, Decided>([
    ["effective_rights_subset_user", rights],
    ["forbidden_flow_unreachable", flow],
  ]);
  const invariants = CROSS_DOMAIN_INVARIANTS.map((invariant): InvariantOutcome => {
    const outcome =
      decided.get(invariant.id) ?? declaredBy(invariant, profile, settings.attestations);
    return {
      id: invariant.id,
      domainIds: invariant.domainIds,
      method: invariant.method,
      status: outcome.status,
      ...(outcome.reason === undefined ? {} : { reason: outcome.reason }),
      checked: outcome.checked,
    };
  });
  const count = (status: InvariantStatus): number =>
    invariants.filter((outcome) => outcome.status === status).length;
  const summary: Readonly<Record<InvariantStatus, number>> = {
    proven: count("proven"),
    refuted: count("refuted"),
    enforced: count("enforced"),
    declared: count("declared"),
    unknown: count("unknown"),
  };
  return deepFreeze({
    version: INVARIANT_VERSION,
    irId: contentId("ir", ir),
    assumptions: result.ok ? result.report.assumptions : PROOF_ASSUMPTIONS,
    invariants,
    summary,
  });
}

export type ProfileBinding =
  | { readonly ok: true; readonly profile: SecurityProfile }
  | { readonly ok: false; readonly code: "invalid_profile"; readonly path: string };

/**
 * A profile covers one policy. Its `irId` must be the content address of the IR it is applied to,
 * or a profile written for another policy could carry its declarations — and its mandatory
 * requirements — onto this one.
 */
export function bindProfile(profile: unknown, ir: SecurityPolicyIR): ProfileBinding {
  const parsed = validateProfile(profile);
  if (!parsed.ok) {
    return { ok: false, code: "invalid_profile", path: parsed.path };
  }
  return parsed.profile.irId === contentId("ir", ir)
    ? { ok: true, profile: parsed.profile }
    : { ok: false, code: "invalid_profile", path: "profile.irId" };
}

/**
 * The cross-domain invariants of an untrusted IR, with an optional profile that can only show what
 * the deployment has declared — it never raises a status. Never throws.
 */
export function crossDomainInvariants(
  ir: unknown,
  profile?: unknown,
  options?: unknown,
): InvariantResult {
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
      return {
        ok: true,
        report: evaluateInvariants(validated.ir, undefined, parsedOptions),
      };
    }
    const parsedProfile = bindProfile(profile, validated.ir);
    if (!parsedProfile.ok) {
      return parsedProfile;
    }
    return {
      ok: true,
      report: evaluateInvariants(validated.ir, parsedProfile.profile, parsedOptions),
    };
  } catch {
    return { ok: false, code: "invariant_error", path: "invariants" };
  }
}
