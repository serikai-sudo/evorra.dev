import { createHash } from "node:crypto";

import {
  canonicalJson,
  isCanonicalPolicyVersion,
  isIsoInstant,
  POLICY_VERSION_LIMITS,
  POLICY_VERSION_VERSION,
  policyVersionRecordSchema,
  policyVersionRootMessage,
  type PolicyVersionRecord,
  type SignedPolicyVersion,
} from "@mcpshield/security-ir";
import { z } from "zod";

import { freezeDeep, snapshotPlain } from "./snapshot";
import type { Signer } from "./types";

/**
 * Sealing a policy version: an approved rule becomes a dated, signed statement of which policy
 * was active, who wrote it and who approved it. Domain 20 — until this exists, a change to the
 * bank's access policy is anonymous and leaves nothing a regulator can check afterwards.
 *
 * The signature covers a domain prefix plus the canonical JSON of the record's digest and its
 * number. The prefix is `mcpshield-evidence/policy-version-v1\n`, so the one operator key that
 * signs passports, tool manifests, checkpoints and policy versions cannot have a signature of one
 * presented as a signature of another. The record itself, its schema and the signed root live in
 * `@mcpshield/security-ir`, shared with whoever reads them, so producer and verifier cannot drift.
 *
 * Unlike the other three artefacts, `approvedAt` is not taken from a clock here: it is the
 * instant the register recorded, and the signature has to cover that instant rather than the
 * moment the signing happened to run. Never throws.
 */

const KEY_ID = /^[0-9a-f]{32}$/;
const SIGNATURE_LENGTH = 64;

/** The approved version to seal; `version` is supplied here. */
export type PolicyVersionInput = {
  readonly versionNumber: number;
  /** The operator's own words, as the register stored them. Hashed, never signed verbatim. */
  readonly requirementText: string;
  readonly irHash: string;
  readonly bundleDigest: string;
  readonly authorSub: string;
  readonly approverSub: string;
  /** ISO 8601 with milliseconds: the instant the register recorded the approval. */
  readonly approvedAt: string;
};

const shapeSchema = z.strictObject({
  versionNumber: z.int().min(1).max(POLICY_VERSION_LIMITS.maxVersionNumber),
  requirementText: z.string().min(1).max(POLICY_VERSION_LIMITS.maxRequirementLength),
  irHash: z.string().regex(/^[0-9a-f]{32}$/),
  bundleDigest: z.string().regex(/^[0-9a-f]{64}$/),
  authorSub: z.string().min(1).max(POLICY_VERSION_LIMITS.maxSubLength),
  approverSub: z.string().min(1).max(POLICY_VERSION_LIMITS.maxSubLength),
  approvedAt: z.string().refine(isIsoInstant),
}) satisfies z.ZodType<PolicyVersionInput>;

export type PolicyVersionSealErrorCode =
  "invalid_input" | "self_approval" | "non_canonicalizable" | "signing_failed";

export type PolicyVersionSealResult =
  | { readonly ok: true; readonly signed: SignedPolicyVersion }
  | { readonly ok: false; readonly code: PolicyVersionSealErrorCode };

/** Seals an approved policy version with the operator's key. Never throws. */
export function sealPolicyVersion(
  input: unknown,
  deps: { readonly signer: Signer },
): PolicyVersionSealResult {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_input" };
    }
    const parsed = shapeSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_input" };
    }
    // Four eyes, refused before anything is signed, and reported on its own: a version approved
    // by its own author is a governance failure, not a malformed field.
    if (parsed.data.authorSub === parsed.data.approverSub) {
      return { ok: false, code: "self_approval" };
    }
    const record: PolicyVersionRecord = {
      version: POLICY_VERSION_VERSION,
      versionNumber: parsed.data.versionNumber,
      requirementHash: createHash("sha256")
        .update(parsed.data.requirementText, "utf8")
        .digest("hex"),
      irHash: parsed.data.irHash,
      bundleDigest: parsed.data.bundleDigest,
      authorSub: parsed.data.authorSub,
      approverSub: parsed.data.approverSub,
      approvedAt: parsed.data.approvedAt,
    };
    // Never sign what verify would refuse.
    if (!policyVersionRecordSchema.safeParse(record).success || !isCanonicalPolicyVersion(record)) {
      return { ok: false, code: "invalid_input" };
    }
    let recordDigest: string;
    try {
      recordDigest = createHash("sha256").update(canonicalJson(record), "utf8").digest("hex");
    } catch {
      return { ok: false, code: "non_canonicalizable" };
    }
    // The signer is read once and inside the guard: a throwing or shifting getter is a signing
    // failure, not a malformed input.
    let keyId: unknown;
    let signature: unknown;
    try {
      keyId = deps.signer.keyId;
      if (typeof keyId !== "string" || !KEY_ID.test(keyId)) {
        return { ok: false, code: "signing_failed" };
      }
      signature = deps.signer.sign(
        policyVersionRootMessage({ versionNumber: record.versionNumber, recordDigest }),
      );
    } catch {
      return { ok: false, code: "signing_failed" };
    }
    if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LENGTH) {
      return { ok: false, code: "signing_failed" };
    }
    const signed: SignedPolicyVersion = {
      record,
      recordDigest,
      signature: {
        algorithm: "ed25519",
        keyId,
        value: Buffer.from(signature).toString("base64"),
      },
    };
    return { ok: true, signed: freezeDeep(signed) };
  } catch {
    return { ok: false, code: "invalid_input" };
  }
}
