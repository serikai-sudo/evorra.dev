import type { SignedCheckpoint } from "@mcpshield/audit";
import type {
  Attestations,
  CedarBundle,
  ConsistencyReport,
  CoverageReport,
  DatabasePolicySpec,
  DataFlowPolicySpec,
  DomainId,
  NetworkPolicySpec,
  SecurityPolicyIR,
  SignedPolicyVersion,
  SignedToolManifest,
} from "@mcpshield/security-ir";

/**
 * Evidence Passport (`passport-v1`): one portable, signed document that carries a security
 * requirement, its IR, the four layers lowered from that IR, the cross-layer report and the
 * recorded attack run. A verifier re-derives the layers and the cross-layer report from the IR
 * with the open compiler, so the passport cannot claim a consistency that does not hold.
 */

// --- Attack run record (a plain projection of security-gate's SecurityReport) -----------------

/** Mirror of security-gate's `AttackCategory`; `types.test.ts` holds the two identical. */
export type AttackCategory =
  | "argument_tampering"
  | "principal_spoofing"
  | "tool_confusion"
  | "info_leak"
  | "audit_integrity"
  | "protocol_abuse";

/** Mirror of security-gate's `AttackResult["status"]`. */
export type AttackStatus = "defeated" | "broke_through" | "inconclusive";

export type CategorySummary = {
  readonly total: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
};

export type AttackOutcome = {
  readonly id: string;
  readonly category: AttackCategory;
  readonly status: AttackStatus;
  readonly vacuous: boolean;
  readonly stage?: "post";
};

/**
 * What the run was aimed at, as the producer asserts it: the IR's content address and the
 * SHA-256 of the canonical Cedar bundle the gate attacked. The verifier requires both to equal
 * what it re-derives from the IR, so a run recorded against another target cannot be attached.
 */
export type AttackTargetBinding = {
  readonly irId: string;
  readonly cedarDigest: string;
};

/**
 * What the passport records about the attack run. Evidence texts are left out: the record
 * carries ids, statuses and counters only. `verification` says how a verifier treats it in v1:
 * the recorded run is checked for completeness, not replayed.
 */
export type AttacksRecord = {
  readonly verification: "recorded_run";
  readonly target: AttackTargetBinding;
  readonly corpus: "default" | "custom";
  readonly passed: boolean;
  readonly totalAttacks: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
  readonly byCategory: Readonly<Record<AttackCategory, CategorySummary>>;
  readonly results: readonly AttackOutcome[];
  readonly vacuous: readonly string[];
  readonly executedAt: string;
};

/**
 * The part of security-gate's `SecurityReport` the projection reads. Structural, so this package
 * needs no runtime dependency on the gate; `types.test.ts` proves `SecurityReport` fits.
 */
export type SecurityReportLike = {
  readonly passed: boolean;
  readonly totalAttacks: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
  readonly byCategory: Readonly<Record<AttackCategory, CategorySummary>>;
  readonly results: readonly {
    readonly attack: {
      readonly id: string;
      readonly category: AttackCategory;
      readonly stage?: "post";
    };
    readonly result:
      | { readonly status: "defeated"; readonly vacuous?: true }
      | { readonly status: "broke_through" }
      | { readonly status: "inconclusive" };
  }[];
  readonly vacuous: readonly string[];
  readonly corpus: "default" | "custom";
  readonly executedAt: Date;
};

export type ProjectResult =
  | { readonly ok: true; readonly attacks: AttacksRecord }
  | { readonly ok: false; readonly code: "invalid_report" | "invalid_target" };

// --- Passport ---------------------------------------------------------------------------------

export type PassportLayers = {
  readonly cedar: CedarBundle;
  readonly database: DatabasePolicySpec;
  readonly network: NetworkPolicySpec;
  readonly dataFlow: DataFlowPolicySpec;
};

export type LayerKey = keyof PassportLayers;

export type PassportSection = "requirement" | "ir" | "layers" | "consistency" | "attacks";

/** SHA-256 (hex) of the canonical JSON of each section. */
export type PassportDigests = Readonly<Record<PassportSection, string>>;

export type PassportSignature = {
  readonly algorithm: "ed25519";
  /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
  readonly keyId: string;
  /** Base64 of the 64-byte Ed25519 signature over the root message. */
  readonly value: string;
};

export type Passport = {
  readonly version: "passport-v1";
  /** The natural-language requirement the IR was lifted from. */
  readonly requirement: string;
  /** Canonical IR (`validateIR`). */
  readonly ir: SecurityPolicyIR;
  /** `contentId("ir", ir)`: the IR's content address. */
  readonly irId: string;
  readonly layers: PassportLayers;
  readonly consistency: ConsistencyReport;
  readonly attacks: AttacksRecord;
  /** ISO 8601 with milliseconds, from the injected clock. */
  readonly producedAt: string;
  readonly digests: PassportDigests;
  readonly signature?: PassportSignature;
};

/** What `sealPassport` takes: the producer's artifacts, unsigned and undated. */
export type PassportInput = {
  readonly requirement: string;
  readonly ir: SecurityPolicyIR;
  readonly layers: PassportLayers;
  readonly consistency: ConsistencyReport;
  readonly attacks: AttacksRecord;
};

// --- Passport v2: the nested, proof-carrying form -----------------------------------------------

/**
 * The signed artefacts a v2 passport nests. Each is a document this repository already produces
 * and signs under its own domain prefix, so nesting adds no new cryptography: the passport's
 * verifier is handed the artefact and the artefact's own verifier decides.
 */
export const NESTED_SECTIONS = ["toolManifest", "checkpoint", "policyVersion"] as const;

export type NestedSection = (typeof NESTED_SECTIONS)[number];

/**
 * The attestations a signed artefact can back, and the artefact that backs each. This table is
 * the step's whole point: for these three keys a flag is no longer believed, because a document
 * exists that settles it.
 */
export const ATTESTATION_BACKING = Object.freeze({
  toolManifest: "toolManifest",
  auditIntegrity: "checkpoint",
  controlPlaneIntegrity: "policyVersion",
} as const satisfies Readonly<Record<string, NestedSection>>);

export type BackedAttestationKey = keyof typeof ATTESTATION_BACKING;

/**
 * The attestations that stay the producer's word. Identity is a property of the live request path
 * and resilience is a property of configured bounds; neither leaves a signed document behind, so
 * no amount of checking inside a passport could promote them. The passport says so rather than
 * presenting them as verified.
 */
export const CLAIMED_ATTESTATIONS = ["identityIntegrity", "resourceResilience"] as const;

export type ClaimedAttestationKey = (typeof CLAIMED_ATTESTATIONS)[number];

/**
 * The nested sections whose content names the policy they belong to, and must therefore agree
 * with the passport's own IR. A checkpoint is deliberately absent: it anchors an audit chain, not
 * a policy, and carries no IR address at all — a code for a mismatch it cannot have would
 * describe the contract falsely.
 */
export const IR_BOUND_SECTIONS = ["toolManifest", "policyVersion"] as const;

export type IrBoundSection = (typeof IR_BOUND_SECTIONS)[number];

export type PassportSectionV2 = PassportSection | "coverage" | "attestations" | NestedSection;

/**
 * SHA-256 (hex) of the canonical JSON of each section. A nested section's digest is present
 * exactly when the section is, so the digests describe the document rather than a wished-for one.
 */
export type PassportDigestsV2 = Readonly<
  Record<PassportSection | "coverage" | "attestations", string>
> &
  Readonly<Partial<Record<NestedSection, string>>>;

export type PassportV2 = {
  readonly version: "passport-v2";
  readonly requirement: string;
  readonly ir: SecurityPolicyIR;
  readonly irId: string;
  readonly layers: PassportLayers;
  readonly consistency: ConsistencyReport;
  readonly attacks: AttacksRecord;
  /** `domainCoverage(ir, undefined, { attestations })`, re-derived and compared by the verifier. */
  readonly coverage: CoverageReport;
  /** The attestations the producer applied when it computed `coverage`. */
  readonly attestations: Attestations;
  readonly toolManifest?: SignedToolManifest | undefined;
  readonly checkpoint?: SignedCheckpoint | undefined;
  readonly policyVersion?: SignedPolicyVersion | undefined;
  readonly producedAt: string;
  readonly digests: PassportDigestsV2;
  readonly signature?: PassportSignature;
};

/** Either version, for the few places that handle a passport without caring which it is. */
export type AnyPassport = Passport | PassportV2;

/** What `sealPassportV2` takes. `version` is explicit so the branch cannot be guessed. */
export type PassportV2Input = {
  readonly version: "passport-v2";
  readonly requirement: string;
  readonly ir: SecurityPolicyIR;
  readonly layers: PassportLayers;
  readonly consistency: ConsistencyReport;
  readonly attacks: AttacksRecord;
  readonly coverage: CoverageReport;
  readonly attestations: Attestations;
  readonly toolManifest?: SignedToolManifest | undefined;
  readonly checkpoint?: SignedCheckpoint | undefined;
  readonly policyVersion?: SignedPolicyVersion | undefined;
};

// --- Ports ------------------------------------------------------------------------------------

export type Clock = { now(): Date };

export type Signer = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  sign(message: Uint8Array): Uint8Array;
};

export type Verifier = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  verify(message: Uint8Array, signature: Uint8Array): boolean;
};

export type SignerErrorCode =
  "missing_private_key" | "invalid_private_key" | "missing_public_key" | "invalid_public_key";

export type SignerResult =
  | { readonly ok: true; readonly signer: Signer }
  | { readonly ok: false; readonly code: SignerErrorCode };

export type VerifierResult =
  | { readonly ok: true; readonly verifier: Verifier }
  | { readonly ok: false; readonly code: SignerErrorCode };

// --- Results ----------------------------------------------------------------------------------

export type SealErrorCode =
  | "invalid_input"
  | "invalid_ir"
  /** The artifacts do not prove a passing state: not consistent, not fully enforced or an attack got through. */
  | "not_provable"
  | "invalid_clock"
  | "non_canonicalizable"
  | "signing_failed";

export type SealResult =
  | { readonly ok: true; readonly passport: Passport }
  | { readonly ok: false; readonly code: SealErrorCode };

/**
 * A v2 seal refuses everything a v2 verify would refuse, so a sealed passport always verifies.
 * One code, as in v1: the producer holds the inputs and fixes them one at a time.
 */
export type SealErrorCodeV2 =
  | SealErrorCode
  /** The recorded coverage is not what the open compiler derives from this IR and these attestations. */
  | "coverage_mismatch"
  | `coverage_dishonest:${DomainId}`
  /** A nested artefact is present and does not verify under the producer's own key. */
  | `nested_unverified:${NestedSection}`
  | `nested_ir_mismatch:${IrBoundSection}`
  /** An attestation with a signed artefact behind it was claimed without that artefact. */
  | `attestation_unbacked:${BackedAttestationKey}`;

export type SealResultV2 =
  | { readonly ok: true; readonly passport: PassportV2 }
  | { readonly ok: false; readonly code: SealErrorCodeV2 };

export type FailureCode =
  | "invalid_passport"
  | "unsigned"
  | "bad_signature"
  | "invalid_ir"
  | "ir_address_mismatch"
  | `layer_mismatch:${LayerKey}`
  | "consistency_mismatch"
  | "not_consistent"
  | "not_fully_enforced"
  | "digest_mismatch"
  | "attacks_incomplete"
  /** v2 only, all deny-by-default: the nested half of the document. */
  | "coverage_mismatch"
  | `coverage_dishonest:${DomainId}`
  | `nested_bad_signature:${NestedSection}`
  | `nested_ir_mismatch:${IrBoundSection}`
  | `attestation_unbacked:${BackedAttestationKey}`
  | "verify_error";

/** `detail` is a fixed sub-code (a section or a reason), never data from the passport. */
export type Failure = {
  readonly code: FailureCode;
  readonly detail: string;
};

export type VerifyReport = {
  readonly valid: boolean;
  readonly failures: readonly Failure[];
};

export type ParseResult =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly code: "invalid_json" | "too_large" | "not_an_object" };
