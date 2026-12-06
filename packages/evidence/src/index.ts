/**
 * @mcpshield/evidence — the Evidence Passport (`passport-v1`): one signed, self-verifying
 * document carrying a requirement, its IR, the four lowered layers, the cross-layer report and
 * the recorded attack run. `verifyPassport` re-derives the layers and the cross-layer report
 * from the IR with the open compiler, so the passport cannot claim more than the IR proves.
 * Nothing here throws to the caller: every entry point returns a result with fixed codes and no
 * key material, policy or data literals.
 */
export {
  ATTACK_CATEGORIES,
  cedarDigestOf,
  checkAttackBinding,
  checkAttacks,
  DEFAULT_CORPUS_IDS,
  DEFAULT_CORPUS_TABLE,
  projectAttacks,
  type CorpusEntry,
} from "./attacks";
export {
  sealCheckpoint,
  type CheckpointInput,
  type CheckpointSealErrorCode,
  type CheckpointSealResult,
} from "./checkpoint-seal";
export {
  type CheckpointFailure,
  type CheckpointFailureCode,
  type CheckpointVerifyReport,
  verifyCheckpoint,
} from "./checkpoint-verify";
export {
  attestationsSchema,
  coverageSchema,
  dishonestlyProvenDomains,
  nestedIrMismatches,
  standsAttested,
  unbackedAttestations,
  verifyNestedSections,
  type NestedVerification,
} from "./nested";
export {
  exportPassport,
  MAX_PASSPORT_BYTES,
  parsePassport,
  SECTION_ORDER,
  SECTION_ORDER_V2,
} from "./passport-file";
export {
  PASSPORT_V2_SECTIONS,
  PASSPORT_V2_VERSION,
  rootMessageV2,
  ROOT_DOMAIN_V2,
  sealPassportV2,
  sectionDigestsV2,
} from "./seal-v2";
export {
  LAYER_KEYS,
  MAX_REQUIREMENT_LENGTH,
  PASSPORT_SECTIONS,
  PASSPORT_VERSION,
  rederiveLayers,
  ROOT_DOMAIN,
  rootMessage,
  sealPassport,
  sectionDigests,
} from "./seal";
export {
  createEd25519Signer,
  createEd25519SignerFromKeys,
  createEd25519Verifier,
  createEd25519VerifierFromKeys,
  EvidenceSignerEnvSchema,
  EvidenceVerifierEnvSchema,
} from "./signer";
export {
  sealToolManifest,
  type ToolManifestSealErrorCode,
  type ToolManifestSealResult,
} from "./tool-manifest-seal";
export {
  type ToolManifestFailure,
  type ToolManifestFailureCode,
  type ToolManifestVerifyReport,
  verifyToolManifest,
} from "./tool-manifest-verify";
export { verifyPassport } from "./verify";
export {
  ATTESTATION_BACKING,
  CLAIMED_ATTESTATIONS,
  IR_BOUND_SECTIONS,
  NESTED_SECTIONS,
} from "./types";
export type {
  AnyPassport,
  AttackCategory,
  AttackOutcome,
  AttacksRecord,
  AttackStatus,
  AttackTargetBinding,
  BackedAttestationKey,
  CategorySummary,
  ClaimedAttestationKey,
  Clock,
  Failure,
  FailureCode,
  IrBoundSection,
  LayerKey,
  NestedSection,
  ParseResult,
  Passport,
  PassportDigests,
  PassportDigestsV2,
  PassportInput,
  PassportLayers,
  PassportSection,
  PassportSectionV2,
  PassportSignature,
  PassportV2,
  PassportV2Input,
  ProjectResult,
  SealErrorCode,
  SealErrorCodeV2,
  SealResult,
  SealResultV2,
  SecurityReportLike,
  Signer,
  SignerErrorCode,
  SignerResult,
  Verifier,
  VerifierResult,
  VerifyReport,
} from "./types";
export {
  sealPolicyVersion,
  type PolicyVersionInput,
  type PolicyVersionSealErrorCode,
  type PolicyVersionSealResult,
} from "./policy-version-seal";
export {
  POLICY_VERSION_FAILURES,
  verifyPolicyVersion,
  type PolicyVersionFailure,
  type PolicyVersionVerifyReport,
} from "./policy-version-verify";
