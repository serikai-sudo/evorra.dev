import type { ToolArgumentsSpec, ValidationBundle } from "@mcpshield/policy-engine";
import {
  canonicalDigest,
  canonicalJson,
  compareManifestNames,
  decodeManifestSignature,
  drainThenable,
  isCanonicalManifestSpec,
  MANIFEST_KEY_ID,
  MANIFEST_PATH_FIELDS,
  manifestRootMessage,
  signedToolManifestSchema,
  snapshotPlain,
} from "@mcpshield/security-ir";
import { z } from "zod";

/**
 * Domain 06, the enforcing half: a policy can be enforced perfectly over a substituted executor,
 * so the deployment must prove that the tools behind this server are the ones the policy was
 * checked against. A signed tool manifest names them; this module decides whether the manifest
 * binds to *this* server, and a server whose manifest does not bind refuses to be built.
 *
 * Six questions, each fail-closed: is the envelope well-formed, is it signed by the operator's
 * key, does it name this policy, does it name this Cedar bundle, does it name exactly this
 * server's tools, and does it name the upstream implementations actually wired in.
 *
 * The envelope's schema, its root message and the signature decoder come from
 * `@mcpshield/security-ir`, which the sealing package also depends on: the producer and the
 * enforcer read one definition, so they cannot drift. Nothing here reaches
 * `@mcpshield/evidence` — that edge would close a cycle through security-gate and audit.
 */

export type ManifestVerifier = {
  readonly algorithm: "ed25519";
  /** First 32 hex digits of SHA-256 over the public key (SPKI DER). */
  readonly keyId: string;
  verify(message: Uint8Array, signature: Uint8Array): boolean;
};

/** Which upstream implementation is wired in behind one tool. */
export type UpstreamBinding = {
  readonly implId: string;
  readonly version: string;
};

/** Tool name -> the implementation this deployment actually calls. */
export type UpstreamBindings = Readonly<Record<string, UpstreamBinding>>;

export const MANIFEST_BINDING_CODES = [
  /** The envelope, or a field accompanying it, is not well-formed; the path says which. */
  "manifest_malformed",
  "manifest_unverified",
  "manifest_ir_mismatch",
  "manifest_bundle_mismatch",
  "manifest_tool_missing",
  /** The manifest records a different argument surface for a tool than this server serves. */
  "manifest_arguments_mismatch",
  "manifest_impl_mismatch",
] as const;

export type ManifestBindingCode = (typeof MANIFEST_BINDING_CODES)[number];

/** `path`: schema field names and indices only — never a tool name, digest, implId or signature. */
export type ManifestBindingDetail = {
  readonly code: ManifestBindingCode;
  readonly path: string;
};

export type ManifestBindingInput = {
  readonly manifest: unknown;
  readonly verifier: unknown;
  readonly irHash: unknown;
  /** The bundle as the factory validated it: the manifest binds what the server will enforce. */
  readonly bundle: ValidationBundle;
  /** Tool name -> the argument declarations the factory will enforce for it. */
  readonly toolArguments: ReadonlyMap<string, ToolArgumentsSpec>;
  readonly upstreamBindings: unknown;
};

const IR_ADDRESS = /^ir-[0-9a-f]{32}$/;

const upstreamBindingsSchema = z.record(
  z.string(),
  z.strictObject({ implId: z.string(), version: z.string() }),
);

/**
 * Field names known to the schema and real array indices; every other key becomes "[key]". Only a
 * numeric segment is an index — a key that merely looks like digits is still the author's text.
 */
function safe(segments: readonly PropertyKey[]): string {
  return [
    "manifest",
    ...segments.map((segment) =>
      typeof segment === "number"
        ? String(segment)
        : MANIFEST_PATH_FIELDS.has(String(segment))
          ? String(segment)
          : "[key]",
    ),
  ].join(".");
}

function detail(
  code: ManifestBindingCode,
  segments: readonly PropertyKey[],
): ManifestBindingDetail {
  return { code, path: safe(segments) };
}

/**
 * The vocabulary's declarations in the manifest's own shape and order, so the two are comparable:
 * `required` is optional in a `ToolSpec` and explicit in the manifest, and a missing one is false.
 */
function argumentSurfaceOf(
  declarations: ToolArgumentsSpec,
): readonly { readonly name: string; readonly type: string; readonly required: boolean }[] {
  return Object.entries(declarations)
    .map(([name, declaration]) => ({
      name,
      type: declaration.type,
      required: declaration.required === true,
    }))
    .sort((left, right) => compareManifestNames(left.name, right.name));
}

/** A verifier, read exactly once: a getter must not answer differently on a later read. */
type CapturedVerifier = {
  readonly keyId: string;
  readonly verify: (message: Uint8Array, signature: Uint8Array) => unknown;
};

function captureVerifier(candidate: unknown): CapturedVerifier | undefined {
  if (typeof candidate !== "object" || candidate === null) {
    return undefined;
  }
  const verify: unknown = Reflect.get(candidate, "verify");
  const keyId: unknown = Reflect.get(candidate, "keyId");
  const algorithm: unknown = Reflect.get(candidate, "algorithm");
  if (
    typeof verify !== "function" ||
    typeof keyId !== "string" ||
    !MANIFEST_KEY_ID.test(keyId) ||
    algorithm !== "ed25519"
  ) {
    return undefined;
  }
  const bound = (message: Uint8Array, signature: Uint8Array): unknown =>
    Reflect.apply(verify, candidate, [message, signature]);
  return { keyId, verify: bound };
}

/**
 * Whether a signed manifest binds to this server. `undefined` means it does; anything else is a
 * fixed code with a value-free path, which the factory raises as `ServerFactoryError("manifest")`.
 * Never throws.
 */
export function validateManifestBinding(
  input: ManifestBindingInput,
): ManifestBindingDetail | undefined {
  try {
    const snapshot = snapshotPlain(input.manifest);
    if (!snapshot.ok) {
      return detail("manifest_malformed", snapshot.path);
    }
    const parsed = signedToolManifestSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const tail: PropertyKey[] = issue?.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
      return detail("manifest_malformed", issue === undefined ? [] : [...issue.path, ...tail]);
    }
    const manifest = parsed.data;
    if (!isCanonicalManifestSpec(manifest.spec)) {
      return detail("manifest_malformed", ["spec"]);
    }
    // Recomputed, never trusted: the signature is checked over this digest, so tampering with the
    // spec breaks the signature instead of merely disagreeing with a field.
    const specDigest = canonicalDigest(manifest.spec);
    if (specDigest !== manifest.specDigest) {
      return detail("manifest_malformed", ["specDigest"]);
    }
    const verifier = captureVerifier(input.verifier);
    if (verifier === undefined) {
      return detail("manifest_malformed", ["verifier"]);
    }
    const signature = manifest.signature;
    if (signature === undefined || signature.keyId !== verifier.keyId) {
      return detail("manifest_unverified", ["signature"]);
    }
    const bytes = decodeManifestSignature(signature.value);
    if (bytes === undefined) {
      return detail("manifest_unverified", ["signature", "value"]);
    }
    const message = manifestRootMessage({
      version: manifest.version,
      producedAt: manifest.producedAt,
      specDigest,
    });
    // Only the literal `true` is a verified signature, and the call is contained: a verifier
    // backed by a key service may answer with a promise or throw, and neither is an acceptance.
    let answer: unknown = false;
    try {
      answer = verifier.verify(message, bytes);
    } catch {
      answer = false;
    }
    drainThenable(answer);
    if (answer !== true) {
      return detail("manifest_unverified", ["signature"]);
    }
    if (typeof input.irHash !== "string" || !IR_ADDRESS.test(input.irHash)) {
      return detail("manifest_malformed", ["irHash"]);
    }
    if (manifest.spec.irId !== input.irHash) {
      return detail("manifest_ir_mismatch", ["spec", "irId"]);
    }
    // Both halves are needed: the address alone would admit another compilation of the same
    // policy, and the digest alone would admit a manifest written for another policy.
    if (manifest.spec.cedarBundleDigest !== canonicalDigest(input.bundle)) {
      return detail("manifest_bundle_mismatch", ["spec", "cedarBundleDigest"]);
    }
    const bindingsSnapshot = snapshotPlain(input.upstreamBindings);
    if (!bindingsSnapshot.ok) {
      return detail("manifest_malformed", ["upstreamBindings"]);
    }
    const bindings = upstreamBindingsSchema.safeParse(bindingsSnapshot.value);
    if (!bindings.success) {
      return detail("manifest_malformed", ["upstreamBindings"]);
    }
    for (const [index, entry] of manifest.spec.tools.entries()) {
      const declarations = input.toolArguments.get(entry.tool);
      if (declarations === undefined) {
        return detail("manifest_tool_missing", ["tools", index]);
      }
      // The signed argument surface is load-bearing, not decorative: a manifest that describes a
      // tool the server does not actually serve would attest to a surface nobody checked.
      if (canonicalJson(entry.arguments) !== canonicalJson(argumentSurfaceOf(declarations))) {
        return detail("manifest_arguments_mismatch", ["tools", index, "arguments"]);
      }
      const wired = bindings.data[entry.tool];
      if (wired === undefined || wired.implId !== entry.implId || wired.version !== entry.version) {
        return detail("manifest_impl_mismatch", ["tools", index]);
      }
    }
    // No index for a tool the manifest omits: there is no position for an absent element, and the
    // server's own tool name must not reach the error either.
    if (manifest.spec.tools.length !== input.toolArguments.size) {
      return detail("manifest_tool_missing", ["tools"]);
    }
    return undefined;
  } catch {
    return detail("manifest_malformed", []);
  }
}
