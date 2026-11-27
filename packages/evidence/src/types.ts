import type {
  CedarBundle,
  ConsistencyReport,
  DatabasePolicySpec,
  DataFlowPolicySpec,
  NetworkPolicySpec,
  SecurityPolicyIR,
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
