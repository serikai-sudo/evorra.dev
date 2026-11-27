import {
  canonicalDigest,
  isCanonicalManifestSpec,
  isIsoInstant,
  MANIFEST_KEY_ID,
  manifestRootMessage,
  TOOL_MANIFEST_VERSION,
  type SignedToolManifest,
  type ToolManifestSpec,
  toolManifestSpecSchema,
} from "@mcpshield/security-ir";

import { freezeDeep, snapshotPlain } from "./snapshot";
import type { Clock, Signer } from "./types";

/**
 * Sealing a tool manifest: the spec `buildToolManifest` derived becomes a dated, signed envelope
 * the server factory can enforce. Domain 06 — Cedar can be enforced perfectly over a substituted
 * executor, so the policy names its executors and the names are signed.
 *
 * The signature covers a domain prefix plus the canonical JSON of `{version, producedAt,
 * specDigest}`, where the digest is SHA-256 over the canonical spec: a key that signs manifests
 * cannot sign an Evidence Passport, and one set of fields has exactly one signed spelling. The
 * envelope, its schema and the root message live in `@mcpshield/security-ir`, which the enforcing
 * package also depends on, so the producer and the enforcer cannot drift apart. Before signing,
 * seal performs the same checks a verifier will, so it never signs what verify would refuse.
 * Never throws.
 */

export type ToolManifestSealErrorCode =
  | "invalid_spec"
  /** Well-shaped but not in canonical form: one spec would have many signed spellings. */
  | "spec_inconsistent"
  | "invalid_clock"
  | "non_canonicalizable"
  | "signing_failed";

export type ToolManifestSealResult =
  | { readonly ok: true; readonly manifest: SignedToolManifest }
  | { readonly ok: false; readonly code: ToolManifestSealErrorCode };

/** Seals a manifest spec with the operator's key. Never throws. */
export function sealToolManifest(
  spec: unknown,
  deps: { readonly signer: Signer; readonly clock: Clock },
): ToolManifestSealResult {
  try {
    const snapshot = snapshotPlain(spec);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_spec" };
    }
    const parsed = toolManifestSpecSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_spec" };
    }
    const canonical: ToolManifestSpec = parsed.data;
    if (!isCanonicalManifestSpec(canonical)) {
      return { ok: false, code: "spec_inconsistent" };
    }
    let now: unknown;
    try {
      now = deps.clock.now();
    } catch {
      return { ok: false, code: "invalid_clock" };
    }
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      return { ok: false, code: "invalid_clock" };
    }
    const producedAt = now.toISOString();
    if (!isIsoInstant(producedAt)) {
      return { ok: false, code: "invalid_clock" };
    }
    let specDigest: string;
    try {
      specDigest = canonicalDigest(canonical);
    } catch {
      return { ok: false, code: "non_canonicalizable" };
    }
    // The signer is read once and inside the guard: a throwing or shifting getter is a signing
    // failure, not a malformed spec.
    let keyId: unknown;
    let signature: unknown;
    try {
      keyId = deps.signer.keyId;
      if (typeof keyId !== "string" || !MANIFEST_KEY_ID.test(keyId)) {
        return { ok: false, code: "signing_failed" };
      }
      signature = deps.signer.sign(
        manifestRootMessage({ version: TOOL_MANIFEST_VERSION, producedAt, specDigest }),
      );
    } catch {
      return { ok: false, code: "signing_failed" };
    }
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      return { ok: false, code: "signing_failed" };
    }
    const manifest: SignedToolManifest = {
      version: TOOL_MANIFEST_VERSION,
      spec: canonical,
      specDigest,
      producedAt,
      signature: {
        algorithm: "ed25519",
        keyId,
        value: Buffer.from(signature).toString("base64"),
      },
    };
    return { ok: true, manifest: freezeDeep(manifest) };
  } catch {
    return { ok: false, code: "invalid_spec" };
  }
}
