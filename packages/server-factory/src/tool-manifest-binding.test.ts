import {
  createHash,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";

import type { PolicyEngine, PolicySet, ValidationBundle } from "@mcpshield/policy-engine";
import {
  canonicalDigest,
  manifestRootMessage,
  TOOL_MANIFEST_VERSION,
  type SignedToolManifest,
  type ToolManifestSpec,
} from "@mcpshield/security-ir";
import { beforeAll, describe, expect, it } from "vitest";

import { createPolicyEnforcedMcpServer, ServerFactoryError } from "./factory";
import { connectTestClient } from "./mcp-test-client";
import type {
  ManifestBindingCode,
  ManifestVerifier,
  UpstreamBindings,
} from "./tool-manifest-binding";
import type {
  PolicyEnforcedServerConfig,
  ResolvedPrincipal,
  ToolVocabulary,
  UpstreamToolResult,
} from "./types";

/**
 * Domain 06 at the server boundary: a manifest that does not bind must stop construction. These
 * are unit facts about the binding; the end-to-end path from a real policy through a real sealed
 * manifest lives in `@mcpshield/evidence`, which may depend on this package.
 */

// --- Keys -------------------------------------------------------------------------------------

type Keys = { readonly verifier: ManifestVerifier; sign(message: Uint8Array): Uint8Array };

function keysOf(): Keys {
  const pair = generateKeyPairSync("ed25519");
  const spki = pair.publicKey.export({ format: "der", type: "spki" });
  const keyId = createHash("sha256").update(spki).digest("hex").slice(0, 32);
  return {
    verifier: {
      algorithm: "ed25519",
      keyId,
      verify: (message, signature) => nodeVerify(null, message, pair.publicKey, signature),
    },
    sign: (message) => new Uint8Array(nodeSign(null, message, pair.privateKey)),
  };
}

let keys: Keys;
let foreign: Keys;

beforeAll(() => {
  keys = keysOf();
  foreign = keysOf();
});

// --- Fixtures ---------------------------------------------------------------------------------

const POLICIES: PolicySet = { "permit-0001": "permit(principal, action, resource);" };
const BUNDLE: ValidationBundle = { policies: POLICIES, schema: "// schema (fake PDP)" };

const VOCABULARY: ToolVocabulary = {
  "credit-dossier-read": {
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
  "branch-report": { server: "reporting", sensitivity: "low", arguments: {} },
};

const IR_HASH = "ir-0123456789abcdef0123456789abcdef";

/** Sorted by tool id, as `buildToolManifest` emits: branch-report, then credit-dossier-read. */
const SPEC: ToolManifestSpec = {
  version: TOOL_MANIFEST_VERSION,
  irId: IR_HASH,
  cedarBundleDigest: canonicalDigest(BUNDLE),
  tools: [
    {
      tool: "branch-report",
      implId: "reporting-adapter",
      version: "3.1.0",
      arguments: [],
      endpoints: [],
      effects: [],
    },
    {
      tool: "credit-dossier-read",
      implId: "core-banking-adapter",
      version: "2.4.1",
      arguments: [{ name: "clientId", type: "string", required: true }],
      endpoints: [],
      effects: [],
    },
  ],
};

const BINDINGS: UpstreamBindings = {
  "branch-report": { implId: "reporting-adapter", version: "3.1.0" },
  "credit-dossier-read": { implId: "core-banking-adapter", version: "2.4.1" },
};

function sealedWith(spec: ToolManifestSpec, signer: Keys = keys): SignedToolManifest {
  const specDigest = canonicalDigest(spec);
  const producedAt = "2026-01-02T03:04:05.678Z";
  const signature = signer.sign(
    manifestRootMessage({ version: TOOL_MANIFEST_VERSION, producedAt, specDigest }),
  );
  return {
    version: TOOL_MANIFEST_VERSION,
    spec,
    specDigest,
    producedAt,
    signature: {
      algorithm: "ed25519",
      keyId: signer.verifier.keyId,
      value: Buffer.from(signature).toString("base64"),
    },
  };
}

function baseConfig(): PolicyEnforcedServerConfig {
  const pdp: PolicyEngine = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: () => ({ decision: "allow", reasons: ["permit-0001"], errors: [] }),
    validate: () => ({ valid: true, errors: [], warnings: [] }),
  };
  return {
    bundle: BUNDLE,
    vocabulary: VOCABULARY,
    pdp,
    upstream: {
      execute: (): Promise<UpstreamToolResult> =>
        Promise.resolve({ kind: "ok", content: [{ type: "text", text: "served" }] }),
    },
    principalResolver: {
      resolve: (): Promise<ResolvedPrincipal> =>
        Promise.resolve({
          agent: { id: "agent-1", labels: ["credit_officer"] },
          requestContext: { branch: "almaty", hour: 10, dataClass: "internal" },
        }),
    },
    audit: { record: (): Promise<void> => Promise.resolve() },
    serverName: "evorra-manifest-test",
    serverVersion: "1.0.0",
  };
}

type Overrides = Partial<PolicyEnforcedServerConfig>;

function bound(overrides: Overrides = {}): PolicyEnforcedServerConfig {
  return {
    ...baseConfig(),
    manifest: sealedWith(SPEC),
    manifestVerifier: keys.verifier,
    irHash: IR_HASH,
    upstreamBindings: BINDINGS,
    ...overrides,
  };
}

function signatureOf(manifest: SignedToolManifest): NonNullable<SignedToolManifest["signature"]> {
  const signature = manifest.signature;
  if (signature === undefined) {
    throw new Error("fixture");
  }
  return signature;
}

/** Replaces parts of a sealed manifest's signature without losing the envelope's exact type. */
function resigned(
  manifest: SignedToolManifest,
  overrides: Partial<NonNullable<SignedToolManifest["signature"]>>,
): SignedToolManifest {
  return { ...manifest, signature: { ...signatureOf(manifest), ...overrides } };
}

/** The same object without one key, without a dynamic `delete`. */
function withoutKey(value: object, drop: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== drop));
}

/**
 * Another base64 spelling of the same 64 bytes: the final character carries unused bits, so a
 * different one decodes identically. A canonical decoder must refuse it.
 */
function alternativeSpelling(head: string, value: string, bytes: Buffer): string | undefined {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let index = 0; index < alphabet.length; index += 1) {
    const candidate = `${head}${alphabet.charAt(index)}==`;
    if (candidate !== value && Buffer.from(candidate, "base64").equals(bytes)) {
      return candidate;
    }
  }
  return undefined;
}

/** Simulates a caller that breaks its type contract (untyped JavaScript, a bug). */
function broken(value: unknown): never {
  return value as never;
}

function refusalOf(overrides: Overrides): ServerFactoryError {
  try {
    createPolicyEnforcedMcpServer(bound(overrides));
  } catch (error: unknown) {
    if (error instanceof ServerFactoryError) {
      return error;
    }
    throw error;
  }
  throw new Error("expected a refusal");
}

function codeOf(overrides: Overrides): { code: ManifestBindingCode | undefined; path?: string } {
  const error = refusalOf(overrides);
  expect(error.field).toBe("manifest");
  expect(error.message).toBe("invalid_config: manifest");
  return error.detail === undefined
    ? { code: undefined }
    : { code: error.detail.code, path: error.detail.path };
}

function specWith(mutate: (spec: ToolManifestSpec) => ToolManifestSpec): SignedToolManifest {
  return sealedWith(mutate(SPEC));
}

// --- Tests ------------------------------------------------------------------------------------

describe("tool manifest binding", () => {
  it("builds a server that still serves calls when the manifest binds", async () => {
    const client = await connectTestClient(createPolicyEnforcedMcpServer(bound()));
    const list = await client.request("tools/list", {});
    expect(list.kind).toBe("result");
    const called = await client.request("tools/call", {
      name: "credit-dossier-read",
      arguments: { clientId: "c-1" },
    });
    expect(JSON.stringify(called)).toContain("served");
    await client.close();
  });

  it("builds a server with no manifest at all, unchanged", () => {
    expect(() => createPolicyEnforcedMcpServer(baseConfig())).not.toThrow();
  });

  it("refuses a manifest without its three companions, naming the missing field", () => {
    for (const field of ["manifest", "manifestVerifier", "irHash", "upstreamBindings"] as const) {
      const config = bound();
      const partial = withoutKey(config, field);
      let caught: unknown;
      try {
        createPolicyEnforcedMcpServer(broken(partial));
      } catch (error: unknown) {
        caught = error;
      }
      expect(caught, field).toBeInstanceOf(ServerFactoryError);
      // Dropping the manifest alone leaves three companions, so that case names a companion.
      const expected = field === "manifest" ? "manifest" : field;
      expect((caught as ServerFactoryError).field, field).toBe(expected);
    }
  });

  it("refuses a malformed envelope with a value-free path", () => {
    const cases: readonly [unknown, string][] = [
      ["not an envelope", "manifest"],
      [{ ...sealedWith(SPEC), version: "tool-manifest-v2" }, "manifest.version"],
      [{ ...sealedWith(SPEC), extra: 1 }, "manifest.[key]"],
      [{ ...sealedWith(SPEC), producedAt: "2026-13-02T03:04:05.678Z" }, "manifest.producedAt"],
      [{ ...sealedWith(SPEC), specDigest: "zz" }, "manifest.specDigest"],
      // Well-shaped but not canonical: one spec would have many signed spellings.
      [specWith((spec) => ({ ...spec, tools: [...spec.tools].reverse() })), "manifest.spec"],
    ];
    for (const [manifest, path] of cases) {
      expect(codeOf({ manifest: broken(manifest) }), path).toEqual({
        code: "manifest_malformed",
        path,
      });
    }
  });

  it("refuses a spec whose recorded digest is not the spec's own", () => {
    const sealed = sealedWith(SPEC);
    expect(
      codeOf({ manifest: { ...sealed, specDigest: canonicalDigest({ other: true }) } }),
    ).toEqual({ code: "manifest_malformed", path: "manifest.specDigest" });
    // Tampering the spec and the digest together keeps them consistent, so the signature speaks.
    const tampered = { ...SPEC, irId: IR_HASH };
    const forged = sealedWith({
      ...tampered,
      tools: SPEC.tools.map((entry) => ({ ...entry, implId: "attacker-adapter" })),
    });
    expect(codeOf({ manifest: resigned(forged, signatureOf(sealed)) })).toEqual({
      code: "manifest_unverified",
      path: "manifest.signature",
    });
  });

  it("refuses an unsigned manifest and one signed by another key", () => {
    const sealed = sealedWith(SPEC);
    const unsigned: Record<string, unknown> = { ...sealed };
    delete unsigned["signature"];
    expect(codeOf({ manifest: broken(unsigned) })).toEqual({
      code: "manifest_unverified",
      path: "manifest.signature",
    });
    expect(codeOf({ manifest: sealedWith(SPEC, foreign) })).toEqual({
      code: "manifest_unverified",
      path: "manifest.signature",
    });
    // The right key id over the wrong bytes is still no signature.
    const swapped = sealedWith(SPEC, foreign);
    expect(codeOf({ manifest: resigned(swapped, { keyId: keys.verifier.keyId }) })).toEqual({
      code: "manifest_unverified",
      path: "manifest.signature",
    });
  });

  it("refuses a second base64 spelling of the same signature bytes", () => {
    const sealed = sealedWith(SPEC);
    const value = sealed.signature?.value;
    if (value === undefined) {
      throw new Error("fixture");
    }
    // The final character carries unused bits; another character decodes to the same 64 bytes.
    const bytes: Buffer = Buffer.from(value, "base64");
    const head: string = value.slice(0, 85);
    const alternative: string | undefined = alternativeSpelling(head, value, bytes);
    if (alternative === undefined) {
      throw new Error("no alternative spelling for this signature");
    }
    expect(codeOf({ manifest: resigned(sealed, { value: alternative }) })).toEqual({
      code: "manifest_unverified",
      path: "manifest.signature.value",
    });
  });

  it("accepts only a literal true from the verifier, and contains a throwing one", () => {
    for (const answer of [1, "true", {}, [], null, undefined, Promise.resolve(true)]) {
      expect(
        codeOf({
          manifestVerifier: broken({
            algorithm: "ed25519",
            keyId: keys.verifier.keyId,
            verify: () => answer,
          }),
        }),
        JSON.stringify(answer),
      ).toEqual({ code: "manifest_unverified", path: "manifest.signature" });
    }
    expect(
      codeOf({
        manifestVerifier: broken({
          algorithm: "ed25519",
          keyId: keys.verifier.keyId,
          verify: () => {
            throw new Error("hsm offline");
          },
        }),
      }),
    ).toEqual({ code: "manifest_unverified", path: "manifest.signature" });
    for (const bad of [
      {},
      { algorithm: "ed25519", keyId: keys.verifier.keyId },
      { algorithm: "rsa", keyId: keys.verifier.keyId, verify: () => true },
      { algorithm: "ed25519", keyId: "short", verify: () => true },
      null,
    ]) {
      expect(codeOf({ manifestVerifier: broken(bad) }), JSON.stringify(bad)).toEqual({
        code: "manifest_malformed",
        path: "manifest.verifier",
      });
    }
  });

  it("refuses a manifest written for another policy or another bundle", () => {
    expect(codeOf({ irHash: "ir-ffffffffffffffffffffffffffffffff" })).toEqual({
      code: "manifest_ir_mismatch",
      path: "manifest.spec.irId",
    });
    for (const bad of ["", "ir-nothex", "0123456789abcdef0123456789abcdef", 1, null]) {
      expect(codeOf({ irHash: broken(bad) }), JSON.stringify(bad)).toEqual({
        code: "manifest_malformed",
        path: "manifest.irHash",
      });
    }
    // Same policy, a different compilation of it: the bundle digest is the second half.
    const otherBundle: ValidationBundle = {
      policies: { ...POLICIES, "permit-0002": "permit(principal, action, resource);" },
      schema: BUNDLE.schema,
    };
    expect(
      codeOf({
        bundle: otherBundle,
        pdp: {
          info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
          authorize: () => ({ decision: "allow", reasons: ["permit-0001"], errors: [] }),
          validate: () => ({ valid: true, errors: [], warnings: [] }),
        },
      }),
    ).toEqual({ code: "manifest_bundle_mismatch", path: "manifest.spec.cedarBundleDigest" });
  });

  it("refuses a tool set that is not exactly this server's", () => {
    // A tool the manifest names but the server does not serve.
    const extra = specWith((spec) => ({
      ...spec,
      tools: [
        ...spec.tools,
        {
          tool: "transfer-funds",
          implId: "payments-adapter",
          version: "1.0",
          arguments: [],
          endpoints: [],
          effects: [],
        },
      ],
    }));
    expect(codeOf({ manifest: extra })).toEqual({
      code: "manifest_tool_missing",
      path: "manifest.tools.2",
    });
    // A tool the server serves but the manifest omits: no index for an absent element.
    const short = specWith((spec) => ({ ...spec, tools: spec.tools.slice(0, 1) }));
    expect(codeOf({ manifest: short })).toEqual({
      code: "manifest_tool_missing",
      path: "manifest.tools",
    });
  });

  it("refuses an implementation that is not the one the manifest names", () => {
    for (const wired of [
      { ...BINDINGS, "branch-report": { implId: "other-adapter", version: "3.1.0" } },
      { ...BINDINGS, "branch-report": { implId: "reporting-adapter", version: "3.1.1" } },
    ]) {
      expect(codeOf({ upstreamBindings: wired })).toEqual({
        code: "manifest_impl_mismatch",
        path: "manifest.tools.0",
      });
    }
    const missing = withoutKey(BINDINGS, "credit-dossier-read");
    expect(codeOf({ upstreamBindings: broken(missing) })).toEqual({
      code: "manifest_impl_mismatch",
      path: "manifest.tools.1",
    });
    for (const bad of ["bindings", [], { "branch-report": { implId: "a" } }, null]) {
      expect(codeOf({ upstreamBindings: broken(bad) }), JSON.stringify(bad)).toEqual({
        code: "manifest_malformed",
        path: "manifest.upstreamBindings",
      });
    }
  });

  it("refuses a manifest that records an argument surface this server does not serve", () => {
    // The signed arguments are load-bearing: a manifest may not attest to a surface nobody checked.
    const dropped = specWith((spec) => ({
      ...spec,
      tools: spec.tools.map((entry) =>
        entry.tool === "credit-dossier-read" ? { ...entry, arguments: [] } : entry,
      ),
    }));
    expect(codeOf({ manifest: dropped })).toEqual({
      code: "manifest_arguments_mismatch",
      path: "manifest.tools.1.arguments",
    });
    // A flipped `required`, a renamed argument and a changed type are each a different surface.
    for (const argument of [
      { name: "clientId", type: "string" as const, required: false },
      { name: "clientRef", type: "string" as const, required: true },
      { name: "clientId", type: "long" as const, required: true },
    ]) {
      const edited = specWith((spec) => ({
        ...spec,
        tools: spec.tools.map((entry) =>
          entry.tool === "credit-dossier-read" ? { ...entry, arguments: [argument] } : entry,
        ),
      }));
      expect(codeOf({ manifest: edited }), JSON.stringify(argument)).toEqual({
        code: "manifest_arguments_mismatch",
        path: "manifest.tools.1.arguments",
      });
    }
    // And a vocabulary whose arguments drifted from the sealed ones is refused symmetrically.
    expect(
      codeOf({
        vocabulary: {
          ...VOCABULARY,
          "credit-dossier-read": {
            server: "core-banking",
            sensitivity: "high",
            arguments: { clientId: { type: "string" } },
          },
        },
      }),
    ).toEqual({ code: "manifest_arguments_mismatch", path: "manifest.tools.1.arguments" });
  });

  it("reads each manifest field once, so a shifting getter cannot skip the binding", () => {
    // Returning the manifest to the all-or-none check and `undefined` to the branch that decides
    // whether to verify would otherwise build a server on a manifest nobody checked.
    let reads = 0;
    const config = bound({ irHash: "ir-ffffffffffffffffffffffffffffffff" });
    const shifting: Record<string, unknown> = { ...withoutKey(config, "manifest") };
    Object.defineProperty(shifting, "manifest", {
      enumerable: true,
      get: () => {
        reads += 1;
        return reads === 1 ? config.manifest : undefined;
      },
    });
    expect(() => createPolicyEnforcedMcpServer(broken(shifting))).toThrow(
      "invalid_config: manifest",
    );
    const verifier = bound().manifestVerifier;
    let keyReads = 0;
    const shiftingVerifier: Record<string, unknown> = { algorithm: "ed25519", verify: () => true };
    Object.defineProperty(shiftingVerifier, "keyId", {
      enumerable: true,
      get: () => {
        keyReads += 1;
        return keyReads === 1 ? keys.verifier.keyId : "ffffffffffffffffffffffffffffffff";
      },
    });
    expect(verifier?.keyId).toBe(keys.verifier.keyId);
    expect(() =>
      createPolicyEnforcedMcpServer(bound({ manifestVerifier: broken(shiftingVerifier) })),
    ).not.toThrow();
  });

  it("treats a digit-shaped unknown key as text, not as an index", () => {
    const sealed = sealedWith(SPEC);
    expect(codeOf({ manifest: broken({ ...sealed, "4111111111111111": 1 }) })).toEqual({
      code: "manifest_malformed",
      path: "manifest.[key]",
    });
  });

  it("names only the field, leaking no tool name, digest, implId or signature", () => {
    const secrets = [
      "credit-dossier-read",
      "branch-report",
      "core-banking-adapter",
      "reporting-adapter",
      SPEC.cedarBundleDigest,
      IR_HASH,
    ];
    const refusals = [
      refusalOf({ irHash: "ir-ffffffffffffffffffffffffffffffff" }),
      refusalOf({ manifest: sealedWith(SPEC, foreign) }),
      refusalOf({ upstreamBindings: {} }),
      refusalOf({
        manifest: specWith((spec) => ({ ...spec, tools: [...spec.tools].reverse() })),
      }),
    ];
    for (const refusal of refusals) {
      const serialized = `${refusal.message}|${refusal.detail?.path ?? ""}|${refusal.detail?.code ?? ""}`;
      for (const secret of secrets) {
        expect(serialized, serialized).not.toContain(secret);
      }
      expect(refusal.message).toBe("invalid_config: manifest");
    }
  });

  it("runs after the other config checks, so each refusal names its own cause", () => {
    // The manifest binds the validated bundle and the accepted tools, so it is judged last.
    expect(
      refusalOf({ maxQueue: broken(-1), irHash: "ir-ffffffffffffffffffffffffffffffff" }).field,
    ).toBe("maxQueue");
    expect(
      refusalOf({
        vocabulary: broken({ "not a tool name!": VOCABULARY["branch-report"] }),
        irHash: "ir-ffffffffffffffffffffffffffffffff",
      }).field,
    ).toBe("vocabulary");
    const rejecting: PolicyEngine = {
      info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
      authorize: () => ({ decision: "deny", reasons: [], errors: [] }),
      validate: () => ({
        valid: false,
        errors: [{ code: "invalid_bundle" as const, severity: "error" as const, message: "no" }],
        warnings: [],
      }),
    };
    expect(refusalOf({ pdp: rejecting, irHash: "ir-ffffffffffffffffffffffffffffffff" }).field).toBe(
      "bundle",
    );
    // And a sound config with a sound manifest is accepted, so nothing above shadows success.
    expect(() => createPolicyEnforcedMcpServer(bound())).not.toThrow();
  });
});

/**
 * A finding of the step 20a review, which applies to every signature check in the system: a
 * verifier backed by a key service may answer with a rejected promise. The `!== true` check
 * refuses it correctly, but an unobserved rejection is an `unhandledRejection`, and Node exits
 * the process on it — the fail-closed refusal would become a crash, which also takes down a
 * server whose other requests were being served correctly.
 */
describe("a manifest verifier that answers with a rejected promise", () => {
  it("refuses the manifest without ending the process", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      expect(
        codeOf({
          manifestVerifier: broken({
            algorithm: "ed25519",
            keyId: keys.verifier.keyId,
            verify: () => Promise.reject(new Error("key service down")),
          }),
        }),
      ).toEqual({ code: "manifest_unverified", path: "manifest.signature" });
      // A control rejection proves the listener fires at the moment of the assertion.
      const control = new Error("control: nobody observes this one");
      void Promise.reject(control);
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      expect(unhandled).toEqual([control]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
