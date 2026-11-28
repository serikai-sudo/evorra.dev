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
export { exportPassport, MAX_PASSPORT_BYTES, parsePassport, SECTION_ORDER } from "./passport-file";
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
export type {
  AttackCategory,
  AttackOutcome,
  AttacksRecord,
  AttackStatus,
  AttackTargetBinding,
  CategorySummary,
  Clock,
  Failure,
  FailureCode,
  LayerKey,
  ParseResult,
  Passport,
  PassportDigests,
  PassportInput,
  PassportLayers,
  PassportSection,
  PassportSignature,
  ProjectResult,
  SealErrorCode,
  SealResult,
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
