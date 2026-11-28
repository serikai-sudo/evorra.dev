import {
  canonicalCheckpointRoot,
  decodeCheckpointSignature,
  isCanonicalCheckpoint,
  signedCheckpointSchema,
} from "@mcpshield/audit";
import { drainThenable } from "@mcpshield/security-ir";

import { snapshotPlain } from "./snapshot";
import type { Verifier } from "./types";

/**
 * Verifying an audit checkpoint: deny by default, every independent failure reported. What a valid
 * checkpoint proves is only that this `(sequenceNumber, hash)` was the chain head at the signed
 * instant — it says nothing about the chain held by one particular database. That comparison is
 * `verifyAuditChain`'s, with `expectedCheckpoints`, and it reports `checkpoint_mismatch` or
 * `checkpoint_truncated` when the stored chain disagrees with a checkpoint it cannot forge.
 * Never throws.
 */

/**
 * There is no `unsigned`: unlike a passport, a signed checkpoint's envelope requires its signature,
 * so a missing one is `invalid_checkpoint` from the schema and a value that is not the canonical
 * base64url spelling of 64 bytes is simply a bad signature.
 */
export type CheckpointFailureCode =
  "invalid_checkpoint" | "bad_signature" | "not_canonical" | "verify_error";

/** `detail` is a fixed sub-code, never data from the checkpoint. */
export type CheckpointFailure = {
  readonly code: CheckpointFailureCode;
  readonly detail: string;
};

export type CheckpointVerifyReport = {
  readonly valid: boolean;
  readonly failures: readonly CheckpointFailure[];
};

/** Verifies a signed checkpoint against the operator's public key. Never throws. */
export function verifyCheckpoint(
  input: unknown,
  deps: { readonly verifier: Verifier },
): CheckpointVerifyReport {
  const failures: CheckpointFailure[] = [];
  const fail = (code: CheckpointFailureCode, detail: string): void => {
    failures.push({ code, detail });
  };
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { valid: false, failures: [{ code: "invalid_checkpoint", detail: "not_plain_data" }] };
    }
    const parsed = signedCheckpointSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { valid: false, failures: [{ code: "invalid_checkpoint", detail: "schema" }] };
    }
    const signed = parsed.data;

    const signature = decodeCheckpointSignature(signed.signature.value);
    if (signature === undefined) {
      fail("bad_signature", "value");
    } else {
      // Only the literal `true` is a verified signature, and the call is contained: a verifier
      // backed by a key service may return a promise or throw, and neither is an acceptance. A
      // throwing port must not discard the failures already found, either.
      let answer: unknown = false;
      try {
        if (signed.signature.keyId === deps.verifier.keyId) {
          answer = deps.verifier.verify(canonicalCheckpointRoot(signed.checkpoint), signature);
        }
      } catch {
        answer = false;
      }
      drainThenable(answer);
      if (answer !== true) {
        fail("bad_signature", "signature");
      }
    }

    if (!isCanonicalCheckpoint(signed.checkpoint)) {
      fail("not_canonical", "checkpoint");
    }
    return { valid: failures.length === 0, failures };
  } catch {
    return { valid: false, failures: [{ code: "verify_error", detail: "exception" }] };
  }
}
