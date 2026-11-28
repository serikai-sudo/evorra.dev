import {
  canonicalDigest,
  decodeManifestSignature,
  drainThenable,
  isCanonicalManifestSpec,
  manifestRootMessage,
  signedToolManifestSchema,
} from "@mcpshield/security-ir";

import { snapshotPlain } from "./snapshot";
import type { Verifier } from "./types";

/**
 * Verifying a tool manifest: deny by default, every independent failure reported. Nothing the
 * producer wrote is taken on trust — the digest is recomputed from the spec and the signature is
 * checked over a root rebuilt from that recomputed digest, so tampering with the spec breaks the
 * signature rather than merely disagreeing with a field.
 *
 * What this cannot say is whether the manifest matches a deployment: the envelope carries no IR
 * and no vocabulary, only their addresses. `@mcpshield/server-factory` makes that binding when it
 * builds a server, and refuses to start when it does not hold. Never throws.
 */

export type ToolManifestFailureCode =
  | "invalid_manifest"
  | "unsigned"
  | "bad_signature"
  | "digest_mismatch"
  | "spec_inconsistent"
  | "verify_error";

/** `detail` is a fixed sub-code, never data from the manifest. */
export type ToolManifestFailure = {
  readonly code: ToolManifestFailureCode;
  readonly detail: string;
};

export type ToolManifestVerifyReport = {
  readonly valid: boolean;
  readonly failures: readonly ToolManifestFailure[];
};

/** Verifies a signed tool manifest against the operator's public key. Never throws. */
export function verifyToolManifest(
  input: unknown,
  deps: { readonly verifier: Verifier },
): ToolManifestVerifyReport {
  const failures: ToolManifestFailure[] = [];
  const fail = (code: ToolManifestFailureCode, detail: string): void => {
    failures.push({ code, detail });
  };
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { valid: false, failures: [{ code: "invalid_manifest", detail: "not_plain_data" }] };
    }
    const parsed = signedToolManifestSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { valid: false, failures: [{ code: "invalid_manifest", detail: "schema" }] };
    }
    const manifest = parsed.data;

    let recomputed: string | undefined;
    try {
      recomputed = canonicalDigest(manifest.spec);
    } catch {
      fail("invalid_manifest", "non_canonicalizable");
    }
    if (recomputed !== undefined && recomputed !== manifest.specDigest) {
      fail("digest_mismatch", "spec");
    }

    if (manifest.signature === undefined) {
      fail("unsigned", "signature");
    } else if (recomputed !== undefined) {
      const message = manifestRootMessage({
        version: manifest.version,
        producedAt: manifest.producedAt,
        specDigest: recomputed,
      });
      const signature = decodeManifestSignature(manifest.signature.value);
      // Only the literal `true` is a verified signature, and the call is contained: a verifier
      // backed by a key service may return a promise or throw, and neither is an acceptance. A
      // throwing port must not discard the failures already found, either.
      let answer: unknown = false;
      try {
        if (signature !== undefined && manifest.signature.keyId === deps.verifier.keyId) {
          answer = deps.verifier.verify(message, signature);
        }
      } catch {
        answer = false;
      }
      drainThenable(answer);
      if (answer !== true) {
        fail("bad_signature", "signature");
      }
    }

    if (!isCanonicalManifestSpec(manifest.spec)) {
      fail("spec_inconsistent", "spec");
    }
    return { valid: failures.length === 0, failures };
  } catch {
    return { valid: false, failures: [{ code: "verify_error", detail: "exception" }] };
  }
}
