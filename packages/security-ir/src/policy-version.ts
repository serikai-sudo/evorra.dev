import { z } from "zod";

import { canonicalJson, isSafeText } from "./canonical";
import { isIsoInstant, MANIFEST_KEY_ID } from "./tool-manifest";

/**
 * A signed policy version (domain 20, step 20a). The fourth artefact the operator's key signs,
 * after the Evidence Passport, the tool manifest and the audit checkpoint.
 *
 * What it answers for a regulator: which policy was active, who wrote it and who approved it.
 * The register row holds the operator's own words; the signature covers their SHA-256 together
 * with the IR address, the compiled Cedar bundle digest and both operators, so the text, the
 * compilation and the two people cannot be separated after the fact. Nobody can present version
 * 7 of one deployment as version 7 of another, because the bundle digest differs.
 *
 * The envelope and the canonical root live here, in security-ir, and the Ed25519 half lives in
 * @mcpshield/evidence — the same split as the tool manifest, for the same reason: the package
 * that signs and the package that reads must share one schema and one root, and neither may
 * depend on the other.
 */

export const POLICY_VERSION_VERSION = "policy-version-v1";

/** Prefix-free against every other signing domain in the system; a test pins all six. */
export const POLICY_VERSION_DOMAIN = "mcpshield-evidence/policy-version-v1\n";

export const POLICY_VERSION_LIMITS = Object.freeze({
  maxRequirementLength: 2_000,
  maxSubLength: 256,
  /** A signed JSON document cannot carry a BigInt, so the version is bounded like a checkpoint. */
  maxVersionNumber: Number.MAX_SAFE_INTEGER,
} as const);

const HEX_32 = /^[0-9a-f]{32}$/;
const HEX_64 = /^[0-9a-f]{64}$/;

export type PolicyVersionRecord = {
  readonly version: typeof POLICY_VERSION_VERSION;
  /** The register's own number, assigned by the writer as `last + 1`. */
  readonly versionNumber: number;
  /** SHA-256 (hex) of the requirement text, so the text is bound without being repeated. */
  readonly requirementHash: string;
  /** `contentId("ir", ir)`: the policy this version is. */
  readonly irHash: string;
  /** SHA-256 (hex) of the canonical JSON of the compiled Cedar bundle. */
  readonly bundleDigest: string;
  readonly authorSub: string;
  /** The second pair of eyes. Never equal to `authorSub`: the database refuses that too. */
  readonly approverSub: string;
  /** ISO 8601 with milliseconds. */
  readonly approvedAt: string;
};

export type PolicyVersionSignature = {
  readonly algorithm: "ed25519";
  /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
  readonly keyId: string;
  /** Base64 of the 64-byte Ed25519 signature over the root message. */
  readonly value: string;
};

export type SignedPolicyVersion = {
  readonly record: PolicyVersionRecord;
  /** SHA-256 (hex) of the canonical JSON of `record`. */
  readonly recordDigest: string;
  readonly signature: PolicyVersionSignature;
};

/**
 * One identity, one spelling. Four eyes is decided by comparing these two strings, so
 * `a@bank.example` and `A@bank.example` must not be able to be two accounts for one human — that
 * human would approve their own policy change, and the signature would say two people did. The
 * same rule holds in `operator_accounts` as a CHECK and in the operator token's `sub`; a
 * non-canonical spelling is refused rather than folded, so nothing has to guess what was meant.
 */
const SUBJECT = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

const subject = z
  .string()
  .min(1)
  .max(POLICY_VERSION_LIMITS.maxSubLength)
  .refine(
    (value) =>
      SUBJECT.test(value) &&
      value === value.toLowerCase() &&
      value === value.normalize("NFC") &&
      isSafeText(value, false),
  );

export const policyVersionRecordSchema = z
  .strictObject({
    version: z.literal(POLICY_VERSION_VERSION),
    versionNumber: z.int().min(1).max(POLICY_VERSION_LIMITS.maxVersionNumber),
    requirementHash: z.string().regex(HEX_64),
    irHash: z.string().regex(HEX_32),
    bundleDigest: z.string().regex(HEX_64),
    authorSub: subject,
    approverSub: subject,
    approvedAt: z.string().refine(isIsoInstant),
  })
  // Four eyes in the signed material itself: a record that says one person did both is not a
  // policy version, whatever the database happens to hold.
  .refine(
    (record) => record.authorSub !== record.approverSub,
  ) satisfies z.ZodType<PolicyVersionRecord>;

export const policyVersionSignatureSchema = z.strictObject({
  algorithm: z.literal("ed25519"),
  keyId: z.string().regex(MANIFEST_KEY_ID),
  // Exactly one spelling of 64 signature bytes; the decoder below re-encodes to confirm.
  value: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
}) satisfies z.ZodType<PolicyVersionSignature>;

export const signedPolicyVersionSchema = z.strictObject({
  record: policyVersionRecordSchema,
  recordDigest: z.string().regex(HEX_64),
  signature: policyVersionSignatureSchema,
}) satisfies z.ZodType<SignedPolicyVersion>;

/**
 * The 64 signature bytes, only if `value` is their one canonical base64 spelling. Shared by the
 * package that signs and the package that verifies: a second spelling of one signature must not
 * be a second valid version.
 */
export function decodePolicyVersionSignature(value: string): Uint8Array | undefined {
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 64 && bytes.toString("base64") === value
    ? new Uint8Array(bytes)
    : undefined;
}

/** True when `record` is in the one form this protocol signs. */
export function isCanonicalPolicyVersion(record: unknown): record is PolicyVersionRecord {
  const parsed = policyVersionRecordSchema.safeParse(record);
  return parsed.success && canonicalJson(parsed.data) === canonicalJson(record);
}

/**
 * The bytes under the signature: the domain prefix, then the canonical JSON of the record's
 * digest and its version number. One function for sealing and for verifying, so the two cannot
 * drift apart.
 */
export function policyVersionRootMessage(core: {
  readonly versionNumber: number;
  readonly recordDigest: string;
}): Uint8Array {
  return new Uint8Array(
    Buffer.from(
      POLICY_VERSION_DOMAIN +
        canonicalJson({
          recordDigest: core.recordDigest,
          versionNumber: core.versionNumber,
        }),
      "utf8",
    ),
  );
}
