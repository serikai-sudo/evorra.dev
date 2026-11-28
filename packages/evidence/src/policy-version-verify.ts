import { createHash } from "node:crypto";

import {
  canonicalJson,
  decodePolicyVersionSignature,
  drainThenable,
  policyVersionRootMessage,
  signedPolicyVersionSchema,
  type SignedPolicyVersion,
} from "@mcpshield/security-ir";

import { snapshotPlain } from "./snapshot";
import type { Verifier } from "./types";

/**
 * Verifying a signed policy version, deny-by-default: a regulator holding the file must be able
 * to say that this very policy, approved by these two people at that instant, was signed by the
 * operator's key — without trusting whoever handed them the file.
 *
 * The digest is recomputed from the record and the signature checked over the **recomputed**
 * digest, so editing the record breaks the signature rather than merely disagreeing with a field.
 * Failures accumulate: a caller sees everything wrong with the artefact, not only the first
 * thing. `verifier.verify` is read as `unknown` and only a literal `true` is a verification; the
 * call has its own try/catch so a port backed by a key service, which may return a promise or
 * throw, cannot be mistaken for an acceptance and cannot lose the failures already found.
 */

/**
 * Every outcome here is reachable. `unsigned` and a separate "not canonical" code are not in the
 * list because the envelope schema requires the signature and refuses an unknown field, and the
 * record it yields is canonical by construction: codes nothing can produce describe the contract
 * falsely, and a reader would look for a case that cannot occur.
 */
export const POLICY_VERSION_FAILURES = [
  "invalid_version",
  "bad_signature",
  "digest_mismatch",
  "verify_error",
] as const;

export type PolicyVersionFailure = (typeof POLICY_VERSION_FAILURES)[number];

export type PolicyVersionVerifyReport = {
  readonly valid: boolean;
  readonly failures: readonly PolicyVersionFailure[];
};

/** Never throws. An exception anywhere becomes `verify_error`, which is not a valid version. */
export function verifyPolicyVersion(
  signed: unknown,
  deps: { readonly verifier: Verifier },
): PolicyVersionVerifyReport {
  const failures: PolicyVersionFailure[] = [];
  try {
    const snapshot = snapshotPlain(signed);
    if (!snapshot.ok) {
      return { valid: false, failures: ["invalid_version"] };
    }
    const parsed = signedPolicyVersionSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { valid: false, failures: ["invalid_version"] };
    }
    const envelope: SignedPolicyVersion = parsed.data;
    const recomputed = createHash("sha256")
      .update(canonicalJson(envelope.record), "utf8")
      .digest("hex");
    if (recomputed !== envelope.recordDigest) {
      failures.push("digest_mismatch");
    }
    const bytes = decodePolicyVersionSignature(envelope.signature.value);
    if (bytes === undefined) {
      failures.push("bad_signature");
      return { valid: false, failures: Object.freeze([...failures]) };
    }
    // Over the recomputed digest, never the recorded one.
    const root = policyVersionRootMessage({
      versionNumber: envelope.record.versionNumber,
      recordDigest: recomputed,
    });
    let answer: unknown = false;
    try {
      if (deps.verifier.keyId !== envelope.signature.keyId) {
        failures.push("bad_signature");
        return { valid: false, failures: Object.freeze([...failures]) };
      }
      answer = deps.verifier.verify(root, bytes);
    } catch {
      failures.push("bad_signature");
      return { valid: false, failures: Object.freeze([...failures]) };
    }
    drainThenable(answer);
    if (answer !== true) {
      failures.push("bad_signature");
    }
    return { valid: failures.length === 0, failures: Object.freeze([...failures]) };
  } catch {
    return { valid: false, failures: ["verify_error"] };
  }
}
