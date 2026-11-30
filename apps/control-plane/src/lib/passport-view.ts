import { ATTESTATION_BACKING, type PassportV2, type VerifyReport } from "@mcpshield/evidence";
import {
  domainById,
  isFormallyVerifiable,
  REGISTRY_ID,
  type CoverageReport,
  type DomainCoverage,
  type DomainPriority,
  type DomainStatus,
  type InvariantOutcome,
} from "@mcpshield/security-ir";
import type { DomainTone } from "@mcpshield/ui/components/domain-tile";
import type { VerifyLine } from "@mcpshield/ui/components/verify-slab";

/**
 * A signed Evidence Passport, shaped into what one screen shows.
 *
 * Pure, and it takes the document and its verification as arguments, the way `live-server.ts` takes
 * the composition: every line here can then be tested against a passport a test built, with no
 * attack corpus and no worker.
 *
 * The one rule this file keeps throughout: a value is shown with whatever says how much it is
 * worth. Four of the 25 domains are derived and re-derived by the verifier; four more rest on an
 * attestation the producer made and two of those can never have a document behind them. An
 * invariant's status is meaningless without its reason. A clear deploy gate is not a covered
 * deployment. Printing any of these bare would be the screen making a claim the document does not.
 */

// --- The verification ---------------------------------------------------------------------------

/**
 * What a failure code means, in words.
 *
 * Only prefixes appear here, because three of the codes carry a suffix the verifier puts there: a
 * layer key, a domain id or a section name. The suffix is data from a closed set and is shown as it
 * stands.
 */
const FAILURE_TEXT: Readonly<Record<string, string>> = {
  invalid_passport: "the document is not a passport this verifier can read",
  unsigned: "the document carries no signature",
  bad_signature: "the signature does not match this deployment's key",
  invalid_ir: "the policy in the document is not valid",
  ir_address_mismatch: "the policy's address does not match its content",
  layer_mismatch: "a layer in the document is not what this policy lowers to",
  consistency_mismatch: "the cross-layer report is not what this policy produces",
  not_consistent: "the layers do not agree with each other",
  not_fully_enforced: "a rule is only partly enforced by a layer",
  digest_mismatch: "a section's digest does not match the section",
  attacks_incomplete: "the recorded attack run is not a complete corpus",
  coverage_mismatch: "the coverage is not what this policy and these attestations produce",
  coverage_dishonest: "a domain is marked proven that nothing can prove",
  nested_bad_signature: "a document inside this passport is not correctly signed",
  nested_ir_mismatch: "a document inside this passport is about a different policy",
  attestation_unbacked: "an attestation has no document in this passport behind it",
  verify_error: "the verification itself could not complete",
};

export type FailureRow = {
  readonly code: string;
  readonly detail: string;
  readonly text: string;
};

/** The prefix before the first colon: the code proper, with its suffix kept separately. */
function failureText(code: string): string {
  const prefix = code.split(":")[0] ?? code;
  return FAILURE_TEXT[prefix] ?? "the verifier refused this document";
}

export function failureRows(report: VerifyReport): readonly FailureRow[] {
  return Object.freeze(
    report.failures.map((failure) =>
      Object.freeze({
        code: failure.code,
        detail: failure.detail,
        text: failureText(failure.code),
      }),
    ),
  );
}

/**
 * Codes after which the verifier stopped, so nothing beyond them was examined.
 *
 * `invalid_passport` comes back alone from the schema check and `verify_error` from an exception;
 * `invalid_ir` ends the block that re-derives the layers. After any of them a line reading `ok`
 * would mean "no failure carried this code", which is not the same as checked — and on this screen
 * those two must not look alike.
 */
const FATAL: ReadonlySet<string> = new Set(["invalid_passport", "verify_error", "invalid_ir"]);

const UNEXAMINED = "not checked: the verifier stopped before this";

/**
 * The slab a regulator reads, from a verification that actually ran.
 *
 * Each line is a thing the verifier checks, and `ok` means this run examined it and found nothing
 * wrong. The lines are built from the report rather than from the passport, so a document that
 * failed somewhere shows which part failed instead of a single red verdict.
 */
export function verifyLines(passport: PassportV2, report: VerifyReport): readonly VerifyLine[] {
  const failed = new Set(report.failures.map((failure) => failure.code.split(":")[0] ?? ""));
  const suffixed = new Set(report.failures.map((failure) => failure.code));
  const stopped = [...failed].some((code) => FATAL.has(code));
  const line = (label: string, ok: boolean, detail: string): VerifyLine =>
    stopped && ok
      ? Object.freeze({ label, status: "fail", detail: UNEXAMINED })
      : Object.freeze({ label, status: ok ? "ok" : "fail", detail });

  const layerLine = (key: "cedar" | "database" | "network" | "dataFlow", label: string) =>
    line(
      label,
      !suffixed.has(`layer_mismatch:${key}`),
      suffixed.has(`layer_mismatch:${key}`)
        ? "not what this policy lowers to"
        : "re-derived, equal",
    );

  return Object.freeze([
    line(
      "signature",
      !failed.has("bad_signature") && !failed.has("unsigned"),
      passport.signature === undefined ? "absent" : `ed25519 · ${passport.signature.keyId}`,
    ),
    line("policy", !failed.has("invalid_ir") && !failed.has("ir_address_mismatch"), passport.irId),
    layerLine("cedar", "authorization"),
    layerLine("database", "database"),
    layerLine("network", "network"),
    layerLine("dataFlow", "data flow"),
    line(
      "cross-layer",
      !failed.has("consistency_mismatch") &&
        !failed.has("not_consistent") &&
        !failed.has("not_fully_enforced"),
      passport.consistency.fullyEnforced
        ? "every rule fully enforced"
        : "some rules only partly enforced",
    ),
    line(
      "digests",
      !failed.has("digest_mismatch") && !failed.has("invalid_passport"),
      `${String(Object.keys(passport.digests).length)} sections`,
    ),
    line(
      "attacks",
      !failed.has("attacks_incomplete"),
      `${String(passport.attacks.defeated)} of ${String(passport.attacks.totalAttacks)} defeated`,
    ),
    line(
      "coverage",
      !failed.has("coverage_mismatch") && !failed.has("coverage_dishonest"),
      `${String(passport.coverage.byStatus.proven)} proven · ${String(passport.coverage.byStatus.enforced)} enforced`,
    ),
    line(
      "attestations",
      !failed.has("attestation_unbacked"),
      `${String(Object.keys(passport.attestations).length)} recorded`,
    ),
    line(
      "nested documents",
      !failed.has("nested_bad_signature") && !failed.has("nested_ir_mismatch"),
      nestedSummary(passport),
    ),
  ]);
}

function nestedSummary(passport: PassportV2): string {
  const present = [
    passport.toolManifest === undefined ? undefined : "tool manifest",
    passport.checkpoint === undefined ? undefined : "audit checkpoint",
    passport.policyVersion === undefined ? undefined : "policy version",
  ].filter((name): name is string => name !== undefined);
  return present.length === 0 ? "none carried" : present.join(", ");
}

// --- What the document proves -------------------------------------------------------------------

/**
 * One claim, and the field of the document that carries it.
 *
 * The four claims used to be hard-coded prose on this screen, which meant a passport with no
 * checkpoint still told the reader its chain was anchored. Each is now tied to what is actually in
 * the file, and a claim with nothing behind it says so rather than disappearing: an absent
 * guarantee is information too.
 */
export type ClaimRow = {
  readonly label: string;
  readonly carried: boolean;
  readonly detail: string;
};

export function claimRows(passport: PassportV2, report: VerifyReport): readonly ClaimRow[] {
  const attacks = passport.attacks;
  // Nothing in a document the verifier rejected is carried. A bad signature or a digest that does
  // not match means the sections cannot be trusted to say what they appear to say, so a green row
  // beside a REJECTED verdict would be the screen vouching for a file it just refused.
  const trusted = report.valid;
  const claim = (label: string, carried: boolean, detail: string, absent?: string): ClaimRow =>
    Object.freeze({
      label,
      carried: trusted && carried,
      detail: !trusted
        ? "this document did not verify, so nothing in it is taken as read"
        : carried
          ? detail
          : (absent ?? detail),
    });
  return Object.freeze([
    claim(
      "The rule is in the document, in the words it was written in",
      passport.requirement.length > 0,
      "the requirement is carried verbatim and its digest is under the signature",
    ),
    claim(
      "Any edit to the decisions up to this entry is detectable",
      passport.checkpoint !== undefined,
      passport.checkpoint === undefined
        ? ""
        : `the chain is anchored at entry ${String(passport.checkpoint.checkpoint.sequenceNumber)} by a signed checkpoint`,
      "no signed checkpoint was in hand when this was built, so the document claims nothing about the chain",
    ),
    claim(
      "The server was attacked, and this is what happened",
      attacks.passed,
      `${String(attacks.defeated)} of ${String(attacks.totalAttacks)} defeated · ${String(attacks.brokeThrough)} through · ${String(attacks.inconclusive)} inconclusive`,
    ),
    claim(
      "The document checks out against the policy inside it",
      report.valid,
      "the four layers, the cross-layer report and the coverage were re-derived from that policy and matched",
      "this verification found something that does not match",
    ),
  ]);
}

// --- Coverage of the 25 domains -----------------------------------------------------------------

/**
 * Four statuses, three tones.
 *
 * `specified` folds into `open`, which is lossless for a live passport: coverage is computed with
 * no profile, and `specified` can only come from a profile's requirements. It is kept here anyway
 * so the mapping is total and the row still carries the status word the report used.
 */
const TONE: Readonly<Record<DomainStatus, DomainTone>> = {
  proven: "proven",
  enforced: "enforced",
  specified: "open",
  not_enforced: "open",
};

/** Which codes the verifier re-derives for itself, and which are the producer's word. */
const DERIVED_CODES: ReadonlySet<string> = new Set([
  "cross_layer",
  "proof_effective_rights_subset_user",
  "proof_forbidden_flow_unreachable",
]);

export type DomainRow = {
  readonly id: string;
  readonly slug: string;
  readonly title: string;
  readonly priority: DomainPriority;
  readonly status: DomainStatus;
  readonly tone: DomainTone;
  readonly backedBy: readonly string[];
  /** True when every code behind this domain is one the verifier re-derived. */
  readonly derived: boolean;
};

export type CoverageView = {
  readonly byPriority: readonly {
    readonly priority: DomainPriority;
    readonly rows: readonly DomainRow[];
  }[];
  readonly byStatus: Readonly<Record<DomainStatus, number>>;
  readonly gate: "clear" | "blocked";
  readonly blockers: readonly string[];
  /**
   * Priority-A domains nothing enforces. The gate is clear whenever nothing checkable is broken,
   * which in this deployment is true while most of the model is unenforced, so the verdict is
   * never shown without this number beside it.
   */
  readonly uncoveredA: number;
  /**
   * False when the passport describes a different model of the 25 domains than this build knows.
   * The report carries no titles, so without this the screen would label someone else's domains
   * with its own words.
   */
  readonly registryMatches: boolean;
};

const PRIORITIES: readonly DomainPriority[] = ["A", "B", "C"];

function domainRow(domain: DomainCoverage, registryMatches: boolean): DomainRow {
  const declared = registryMatches ? domainById(domain.domainId) : undefined;
  return Object.freeze({
    id: domain.domainId,
    slug: domain.slug,
    // The slug, not an invented title, when this build does not know the model the passport uses.
    title: declared?.title ?? domain.slug,
    priority: domain.priority,
    // Honest status, a third time: the report refuses it, the verifier refuses it, and the screen
    // refuses to print `proven` for a domain no proof can discharge.
    status:
      domain.status === "proven" && !isFormallyVerifiable(domain.domainId)
        ? "enforced"
        : domain.status,
    tone:
      domain.status === "proven" && !isFormallyVerifiable(domain.domainId)
        ? TONE.enforced
        : TONE[domain.status],
    backedBy: Object.freeze([...domain.backedBy]),
    derived: domain.backedBy.length > 0 && domain.backedBy.every((code) => DERIVED_CODES.has(code)),
  });
}

function blockerText(coverage: CoverageReport): readonly string[] {
  return Object.freeze(
    coverage.blockers.map((blocker) =>
      blocker.reason === "layer_not_enforced" || blocker.reason === "mandatory_requirement_unmet"
        ? `${blocker.reason} · domain ${blocker.domainId}`
        : `${blocker.reason} · ${blocker.invariant} · domains ${blocker.domainIds.join(", ")}`,
    ),
  );
}

export function coverageView(coverage: CoverageReport): CoverageView {
  const registryMatches = coverage.registryId === REGISTRY_ID;
  const rows = coverage.domains.map((domain) => domainRow(domain, registryMatches));
  return Object.freeze({
    byPriority: Object.freeze(
      PRIORITIES.map((priority) =>
        Object.freeze({
          priority,
          // Registry order, which is the order the report carries.
          rows: Object.freeze(rows.filter((row) => row.priority === priority)),
        }),
      ),
    ),
    byStatus: coverage.byStatus,
    gate: coverage.deployGate,
    blockers: blockerText(coverage),
    uncoveredA: coverage.byPriority.A.not_enforced + coverage.byPriority.A.specified,
    registryMatches,
  });
}

// --- The nine cross-domain invariants -----------------------------------------------------------

/**
 * What a reason means. Shown always, never the status alone.
 *
 * A `platform` invariant reads `enforced` whether or not anything attested it, and only the reason
 * tells the two apart: `control_plane_integrity` reads `enforced` with `partial_mechanism` in this
 * deployment while its one domain, 20, reads `not_enforced`. A row that printed the status by
 * itself would tell a regulator the control plane is enforced.
 */
const REASON_TEXT: Readonly<Record<string, string>> = {
  undecided: "the prover did not decide",
  budget_exhausted: "the prover ran out of budget",
  abstraction_too_large: "the space was too large to exhaust",
  vacuous: "there was nothing to prove",
  no_mechanism: "declared, with no mechanism in existence",
  partial_mechanism: "a mechanism exists and nothing attested it here",
  verified_mechanism: "the producer reported having verified the mechanism",
  not_declared: "nothing was declared",
  prover_unavailable: "the prover could not run",
};

export type InvariantRow = {
  readonly id: string;
  readonly status: string;
  readonly reason?: string;
  readonly reasonText: string;
  readonly domainIds: readonly string[];
  /** `proven` and `refuted` come from the prover; everything else is weaker, and says which. */
  readonly proved: boolean;
};

export function invariantRows(coverage: CoverageReport): readonly InvariantRow[] {
  return Object.freeze(
    coverage.invariants.invariants.map((outcome: InvariantOutcome) =>
      Object.freeze({
        id: outcome.id,
        status: outcome.status,
        ...(outcome.reason === undefined ? {} : { reason: outcome.reason }),
        reasonText:
          outcome.reason === undefined
            ? // Absent exactly for `proven` and `refuted`: the prover decided, so there is no
              // weaker story to tell.
              "the prover decided this"
            : (REASON_TEXT[outcome.reason] ?? "no reason recorded"),
        domainIds: Object.freeze([...outcome.domainIds]),
        proved: outcome.status === "proven" || outcome.status === "refuted",
      }),
    ),
  );
}

// --- The documents inside -----------------------------------------------------------------------

export type NestedRow = {
  readonly label: string;
  readonly present: boolean;
  readonly detail: string;
};

/**
 * The three documents a passport can carry, and what each binds.
 *
 * A checkpoint carries no policy binding at all, which is why no `nested_ir_mismatch:checkpoint`
 * code exists: it anchors a chain, not a policy.
 */
export function nestedRows(passport: PassportV2): readonly NestedRow[] {
  const manifest = passport.toolManifest;
  const checkpoint = passport.checkpoint;
  const version = passport.policyVersion;
  return Object.freeze([
    Object.freeze({
      label: "Signed tool manifest",
      present: manifest !== undefined,
      detail:
        manifest === undefined
          ? "not carried"
          : `${String(manifest.spec.tools.length)} tools · key ${manifest.signature?.keyId ?? "unsigned"}`,
    }),
    Object.freeze({
      label: "Signed audit checkpoint",
      present: checkpoint !== undefined,
      detail:
        checkpoint === undefined
          ? "not carried, so the document claims nothing about the chain"
          : `entry ${String(checkpoint.checkpoint.sequenceNumber)} · key ${checkpoint.signature.keyId}`,
    }),
    Object.freeze({
      label: "Signed policy version",
      present: version !== undefined,
      detail:
        version === undefined
          ? "not carried: this deployment has no signed register of policy versions"
          : `version ${String(version.record.versionNumber)} · key ${version.signature.keyId}`,
    }),
  ]);
}

/**
 * The attestations the document records, with whether a document in the same file could ever back
 * one. Identity and resilience cannot: they are the producer's word by design, and the verifier
 * demands nothing for them.
 *
 * Read from the verifier's own map rather than copied, so a key that gains or loses its backing in
 * `@mcpshield/evidence` cannot leave this screen describing the old rule.
 */
const BACKABLE: ReadonlySet<string> = new Set(Object.keys(ATTESTATION_BACKING));

export type AttestationRow = {
  readonly key: string;
  readonly backable: boolean;
};

export function attestationRows(passport: PassportV2): readonly AttestationRow[] {
  return Object.freeze(
    Object.keys(passport.attestations)
      .sort()
      .map((key) => Object.freeze({ key, backable: BACKABLE.has(key) })),
  );
}
