import { createHash } from "node:crypto";

import { z } from "zod";

import {
  canonicalJson,
  compareCodeUnits,
  contentId,
  deepFreeze,
  isSafeText,
  safePath,
  snapshotPlain,
  sortedUniqueCanonical,
  sortedUniqueText,
} from "./canonical";
import { cedarLowering } from "./lower-cedar";
import type { ToolDecl } from "./types";
import {
  ARGUMENT_NAME_PATTERN,
  ARGUMENT_TYPES,
  DB_IDENTIFIER_PATTERN,
  hostSchema,
  portSchema,
  protocolSchema,
  validateIR,
  zoneSchema,
} from "./validate";

/**
 * The tool manifest (`tool-manifest-v1`): which tools exist, with which arguments, network
 * destinations and data effects, under which policy, and which upstream implementation stands
 * behind each one. Domain 06 of the registry: Cedar can be enforced perfectly over a substituted
 * executor, so the policy has to name its executors and a server has to refuse to start when the
 * names do not match.
 *
 * This module is pure derivation: an IR plus the operator's bindings become one canonical spec.
 * It signs nothing — `@mcpshield/evidence` seals it, `@mcpshield/server-factory` enforces it — and
 * the only cryptography here is the SHA-256 that binds the spec to a Cedar bundle.
 */

export const TOOL_MANIFEST_VERSION = "tool-manifest-v1";

export const MANIFEST_LIMITS = Object.freeze({
  /** Mirrors the IR's own `maxDeclarations`: the spec can never exceed what the IR declares. */
  maxTools: 256,
  maxArguments: 256,
  maxEndpoints: 256,
  maxEffects: 256,
  maxColumns: 256,
  maxName: 256,
  /** `implId` and `version` are the operator's words, not identifiers of ours. */
  maxImplText: 128,
} as const);

/** Which upstream implementation stands behind one tool, as the operator declares it. */
export type ToolBinding = {
  readonly tool: string;
  readonly implId: string;
  readonly version: string;
};

export type ManifestArgument = {
  readonly name: string;
  readonly type: (typeof ARGUMENT_TYPES)[number];
  readonly required: boolean;
};

export type ManifestEndpoint = {
  readonly id: string;
  readonly host: string;
  readonly port: number;
  readonly protocol: string;
  readonly zone: z.infer<typeof zoneSchema>;
};

export type ManifestEffect = {
  readonly dataset: string;
  readonly operation: "read" | "write" | "delete";
  readonly columns: readonly string[];
};

export type ManifestToolEntry = {
  readonly tool: string;
  readonly implId: string;
  readonly version: string;
  readonly arguments: readonly ManifestArgument[];
  readonly endpoints: readonly ManifestEndpoint[];
  readonly effects: readonly ManifestEffect[];
};

export type ToolManifestSpec = {
  readonly version: "tool-manifest-v1";
  /** `contentId("ir", ir)`: which policy these tools were derived from. */
  readonly irId: string;
  /** SHA-256 (hex) of the canonical Cedar bundle lowered from that IR. */
  readonly cedarBundleDigest: string;
  readonly tools: readonly ManifestToolEntry[];
};

export type ManifestErrorCode =
  | "invalid_ir"
  | "invalid_bindings"
  /** A binding names a tool the IR does not declare. */
  | "unknown_tool"
  /** A tool the IR declares has no binding: an unbound executor would run unnamed. */
  | "missing_binding"
  | "duplicate_binding"
  | "lowering_failed"
  | "manifest_error";

/** `path`: schema field names and indices only, never a tool id, an implId or a host. */
export type ManifestFailure = {
  readonly ok: false;
  readonly code: ManifestErrorCode;
  readonly path: string;
};

export type ToolManifestResult =
  { readonly ok: true; readonly spec: ToolManifestSpec } | ManifestFailure;

// --- Schema -----------------------------------------------------------------------------------

/** Every field name that may appear in a manifest path, here or in the packages downstream. */
export const MANIFEST_PATH_FIELDS: ReadonlySet<string> = new Set([
  "algorithm",
  "arguments",
  "bindings",
  "cedarBundleDigest",
  "columns",
  "dataset",
  "effects",
  "endpoints",
  "host",
  "id",
  "implId",
  "irHash",
  "irId",
  "keyId",
  "name",
  "operation",
  "port",
  "producedAt",
  "protocol",
  "required",
  "signature",
  "spec",
  "specDigest",
  "tool",
  "tools",
  "type",
  "upstreamBindings",
  "value",
  "verifier",
  "version",
  "zone",
]);

const manifestName = z
  .string()
  .min(1)
  .max(MANIFEST_LIMITS.maxName)
  .refine((value) => isSafeText(value, false));

const implText = z
  .string()
  .min(1)
  .max(MANIFEST_LIMITS.maxImplText)
  .refine((value) => isSafeText(value, false));

const identifier = z.string().regex(DB_IDENTIFIER_PATTERN);

/**
 * The spec's own shape, exported so evidence and server-factory judge a manifest by this schema
 * instead of writing their own: one shape, one place, no drift.
 */
export const toolManifestSpecSchema = z.strictObject({
  version: z.literal(TOOL_MANIFEST_VERSION),
  irId: z.string().regex(/^ir-[0-9a-f]{32}$/),
  cedarBundleDigest: z.string().regex(/^[0-9a-f]{64}$/),
  tools: z
    .array(
      z.strictObject({
        tool: manifestName,
        implId: implText,
        version: implText,
        arguments: z
          .array(
            z.strictObject({
              name: z.string().regex(ARGUMENT_NAME_PATTERN),
              type: z.enum(ARGUMENT_TYPES),
              required: z.boolean(),
            }),
          )
          .max(MANIFEST_LIMITS.maxArguments),
        endpoints: z
          .array(
            z.strictObject({
              id: manifestName,
              host: hostSchema,
              port: portSchema,
              protocol: protocolSchema,
              zone: zoneSchema,
            }),
          )
          .max(MANIFEST_LIMITS.maxEndpoints),
        effects: z
          .array(
            z.strictObject({
              dataset: identifier,
              operation: z.enum(["read", "write", "delete"]),
              columns: z.array(identifier).max(MANIFEST_LIMITS.maxColumns),
            }),
          )
          .max(MANIFEST_LIMITS.maxEffects),
      }),
    )
    .max(MANIFEST_LIMITS.maxTools),
}) satisfies z.ZodType<ToolManifestSpec>;

const bindingsSchema = z.strictObject({
  bindings: z
    .array(z.strictObject({ tool: manifestName, implId: implText, version: implText }))
    .max(MANIFEST_LIMITS.maxTools),
});

// --- Digest -----------------------------------------------------------------------------------

/**
 * SHA-256 (hex) of a value's canonical JSON — the same three lines as `cedarDigestOf` in
 * `@mcpshield/evidence`, which cannot be imported here because evidence depends on this package.
 * A cross-package test holds the two byte-identical. Throws `CanonicalError` on non-plain data.
 */
/** The order every manifest list is in: locale-independent, over UTF-16 code units. */
export const compareManifestNames = compareCodeUnits;

export function canonicalDigest(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

// --- Canonical form ---------------------------------------------------------------------------

function isSortedUnique(values: readonly string[]): boolean {
  for (let index = 1; index < values.length; index += 1) {
    const previous = values[index - 1];
    const current = values[index];
    if (
      previous === undefined ||
      current === undefined ||
      compareCodeUnits(previous, current) >= 0
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Whether a spec is in the one form `buildToolManifest` produces: every list sorted and free of
 * duplicates. A spec that is merely well-shaped has many spellings, and a signature over one of
 * them would say nothing about the others.
 */
export function isCanonicalManifestSpec(spec: ToolManifestSpec): boolean {
  if (!isSortedUnique(spec.tools.map((entry) => entry.tool))) {
    return false;
  }
  return spec.tools.every(
    (entry) =>
      isSortedUnique(entry.arguments.map((argument) => argument.name)) &&
      isSortedUnique(entry.endpoints.map((endpoint) => endpoint.id)) &&
      isSortedUnique(entry.effects.map((effect) => canonicalJson(effect))) &&
      entry.effects.every((effect) => isSortedUnique(effect.columns)),
  );
}

// --- Build ------------------------------------------------------------------------------------

/**
 * Keeps only schema field names and real array indices: a key that merely looks like digits is
 * still the author's own text, so it is replaced before `safePath` can echo it.
 */
function safeSegments(segments: readonly PropertyKey[]): readonly PropertyKey[] {
  return segments.map((segment) =>
    typeof segment === "number" || MANIFEST_PATH_FIELDS.has(String(segment)) ? segment : "[key]",
  );
}

function fail(code: ManifestErrorCode, segments: readonly PropertyKey[]): ManifestFailure {
  return {
    ok: false,
    code,
    path: safePath("manifest", safeSegments(segments), MANIFEST_PATH_FIELDS),
  };
}

function issuePath(issue: z.core.$ZodIssue): string {
  const tail: PropertyKey[] = issue.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
  return safePath("manifest", safeSegments([...issue.path, ...tail]), MANIFEST_PATH_FIELDS);
}

type ParsedBindings =
  { readonly ok: true; readonly bindings: readonly ToolBinding[] } | ManifestFailure;

function parseBindings(input: unknown): ParsedBindings {
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return fail("invalid_bindings", snapshot.path);
  }
  const parsed = bindingsSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      code: "invalid_bindings",
      path: issue === undefined ? "manifest.bindings" : issuePath(issue),
    };
  }
  return { ok: true, bindings: parsed.data.bindings };
}

function entryOf(tool: ToolDecl, binding: ToolBinding): ManifestToolEntry {
  return {
    tool: tool.id,
    implId: binding.implId,
    version: binding.version,
    arguments: tool.arguments
      .map((argument) => ({
        name: argument.name,
        type: argument.type,
        required: argument.required,
      }))
      .sort((left, right) => compareCodeUnits(left.name, right.name)),
    endpoints: tool.endpoints
      .map((endpoint) => ({
        id: endpoint.id,
        host: endpoint.host,
        port: endpoint.port,
        protocol: endpoint.protocol,
        zone: endpoint.zone,
      }))
      .sort((left, right) => compareCodeUnits(left.id, right.id)),
    effects: sortedUniqueCanonical(
      tool.effects.map((effect) => ({
        dataset: effect.dataset,
        operation: effect.operation,
        columns: sortedUniqueText(effect.columns),
      })),
    ),
  };
}

/**
 * An IR plus the operator's bindings become one canonical manifest spec. Never throws: every
 * refusal is a fixed code with a value-free path. The tool set must match the IR exactly in both
 * directions — an unbound tool would run an unnamed executor, and a binding for an undeclared
 * tool means the operator and the policy disagree about what exists.
 */
export function buildToolManifest(ir: unknown, bindings: unknown): ToolManifestResult {
  try {
    const validated = validateIR(ir);
    if (!validated.ok) {
      return { ok: false, code: "invalid_ir", path: validated.path };
    }
    const parsed = parseBindings(bindings);
    if (!parsed.ok) {
      return parsed;
    }
    const byTool = new Map<string, ToolBinding>();
    for (const [index, binding] of parsed.bindings.entries()) {
      if (byTool.has(binding.tool)) {
        return fail("duplicate_binding", ["bindings", index, "tool"]);
      }
      byTool.set(binding.tool, binding);
    }
    // `normalizeIR` orders `resources` by the canonical JSON of the whole declaration, so tools
    // and datasets interleave and the order is not by id: sort the tools here.
    const tools = validated.ir.resources
      .filter((resource): resource is ToolDecl => resource.kind === "tool")
      .sort((left, right) => compareCodeUnits(left.id, right.id));
    const declared = new Set(tools.map((tool) => tool.id));
    for (const [index, binding] of parsed.bindings.entries()) {
      if (!declared.has(binding.tool)) {
        return fail("unknown_tool", ["bindings", index, "tool"]);
      }
    }
    // No index: there is no meaningful position for an element that is absent.
    if (tools.some((tool) => !byTool.has(tool.id))) {
      return fail("missing_binding", ["bindings"]);
    }
    const lowered = cedarLowering.lower(validated.ir);
    if (!lowered.ok) {
      return fail("lowering_failed", []);
    }
    const entries: ManifestToolEntry[] = [];
    for (const tool of tools) {
      const binding = byTool.get(tool.id);
      if (binding === undefined) {
        return fail("missing_binding", ["bindings"]);
      }
      entries.push(entryOf(tool, binding));
    }
    const spec: ToolManifestSpec = {
      version: TOOL_MANIFEST_VERSION,
      irId: contentId("ir", validated.ir),
      cedarBundleDigest: canonicalDigest(lowered.output),
      tools: entries,
    };
    return { ok: true, spec: deepFreeze(spec) };
  } catch {
    return fail("manifest_error", []);
  }
}

// --- Signed envelope --------------------------------------------------------------------------

/**
 * The envelope a signature covers. It lives here, not in `@mcpshield/evidence`, because both the
 * package that signs a manifest and the package that enforces one depend on this package and
 * neither may depend on the other: one schema and one root message, so the two cannot drift.
 * Only the keys live here — signing and verification stay with evidence.
 */

/** Domain separation: a key that signs manifests cannot sign an Evidence Passport, or the reverse. */
export const TOOL_MANIFEST_DOMAIN = "mcpshield-evidence/tool-manifest-v1\n";

export type ManifestSignature = {
  readonly algorithm: "ed25519";
  /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
  readonly keyId: string;
  /** Base64 of the 64-byte Ed25519 signature over the root message. */
  readonly value: string;
};

export type SignedToolManifest = {
  readonly version: "tool-manifest-v1";
  readonly spec: ToolManifestSpec;
  /** SHA-256 (hex) of the canonical JSON of `spec`. */
  readonly specDigest: string;
  /** ISO 8601 with milliseconds, from the producer's injected clock. */
  readonly producedAt: string;
  readonly signature?: ManifestSignature;
};

const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** An ISO instant with milliseconds that round-trips through `Date`: no impossible dates. */
export function isIsoInstant(value: string): boolean {
  if (!ISO_MILLIS.test(value)) {
    return false;
  }
  const time = new Date(value).getTime();
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

/** A signer's key id: the first 32 hex digits of SHA-256 over its public key (SPKI DER). */
export const MANIFEST_KEY_ID = /^[0-9a-f]{32}$/;

/**
 * The 64 signature bytes, only if `value` is their one canonical base64 spelling. Shared by the
 * package that seals a manifest and the one that enforces it: a second spelling of one signature
 * must not be a second valid manifest.
 */
export function decodeManifestSignature(value: string): Uint8Array | undefined {
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 64 && bytes.toString("base64") === value
    ? new Uint8Array(bytes)
    : undefined;
}

export const manifestSignatureSchema = z.strictObject({
  algorithm: z.literal("ed25519"),
  keyId: z.string().regex(MANIFEST_KEY_ID),
  // Exactly one spelling of 64 signature bytes; the decoder above re-encodes to confirm.
  value: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
}) satisfies z.ZodType<ManifestSignature>;

export const signedToolManifestSchema = z.strictObject({
  version: z.literal(TOOL_MANIFEST_VERSION),
  spec: toolManifestSpecSchema,
  specDigest: z.string().regex(/^[0-9a-f]{64}$/),
  producedAt: z.string().refine(isIsoInstant),
  signature: manifestSignatureSchema.exactOptional(),
}) satisfies z.ZodType<SignedToolManifest>;

/**
 * The bytes under the signature: the domain, then the canonical JSON of the envelope's core. The
 * spec is bound by its 256-bit digest, so a signature over this root is a signature over the spec.
 */
export function manifestRootMessage(core: {
  readonly version: string;
  readonly producedAt: string;
  readonly specDigest: string;
}): Uint8Array {
  return new Uint8Array(
    Buffer.from(
      TOOL_MANIFEST_DOMAIN +
        canonicalJson({
          version: core.version,
          producedAt: core.producedAt,
          specDigest: core.specDigest,
        }),
      "utf8",
    ),
  );
}
