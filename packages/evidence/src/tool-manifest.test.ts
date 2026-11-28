import { describe, expect, it } from "vitest";

import {
  buildToolManifest,
  canonicalDigest,
  canonicalJson,
  manifestRootMessage,
  TOOL_MANIFEST_DOMAIN,
  TOOL_MANIFEST_VERSION,
  type SignedToolManifest,
  type ToolManifestSpec,
} from "@mcpshield/security-ir";

import { cedarDigestOf } from "./attacks";
import { rootMessage, sectionDigests } from "./seal";
import {
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  FOREIGN_VERIFIER,
  liftOrThrow,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_VOCABULARY,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import { sealToolManifest } from "./tool-manifest-seal";
import { verifyToolManifest } from "./tool-manifest-verify";
import type { Clock, Signer } from "./types";

/**
 * Sealing and verifying a tool manifest: domain 06's signed half. One key is shared with the
 * Evidence Passport and separated only by the domain prefix, so the isolation is tested in both
 * directions.
 */

const ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);

const BINDINGS = {
  bindings: [
    { tool: "credit-dossier-read", implId: "core-banking-adapter", version: "2.4.1" },
    { tool: "transfer-funds", implId: "payments-adapter", version: "1.0.0" },
  ],
};

const SPEC: ToolManifestSpec = ((): ToolManifestSpec => {
  const built = buildToolManifest(ir, BINDINGS);
  if (!built.ok) {
    throw new Error(`${built.code} ${built.path}`);
  }
  return built.spec;
})();

function sealed(spec: ToolManifestSpec = SPEC, signer: Signer = TEST_SIGNER): SignedToolManifest {
  const result = sealToolManifest(spec, { signer, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.manifest;
}

function signatureOf(manifest: SignedToolManifest): NonNullable<SignedToolManifest["signature"]> {
  const signature = manifest.signature;
  if (signature === undefined) {
    throw new Error("fixture");
  }
  return signature;
}

function codesOf(manifest: unknown, verifier = TEST_VERIFIER): readonly string[] {
  return verifyToolManifest(manifest, { verifier }).failures.map((failure) => failure.code);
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

/** Simulates a producer or caller that breaks its type contract. */
function broken(value: unknown): never {
  return value as never;
}

describe("sealToolManifest and verifyToolManifest", () => {
  it("seals a derived spec and verifies it", () => {
    const manifest = sealed();
    expect(manifest.version).toBe(TOOL_MANIFEST_VERSION);
    expect(manifest.specDigest).toBe(canonicalDigest(SPEC));
    expect(manifest.producedAt).toBe("2026-11-27T09:30:00.000Z");
    expect(signatureOf(manifest).algorithm).toBe("ed25519");
    expect(signatureOf(manifest).keyId).toBe(TEST_SIGNER.keyId);
    expect(verifyToolManifest(manifest, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    expect(Object.isFrozen(manifest)).toBe(true);
    expect(Object.isFrozen(manifest.spec.tools)).toBe(true);
  });

  it("matches the Cedar digest convention the passport already uses", () => {
    // `security-ir` cannot import `cedarDigestOf` (evidence depends on it, not the reverse), so
    // the two three-line digests are held identical here, where both are visible.
    expect(canonicalDigest(SPEC)).toBe(cedarDigestOf(SPEC));
    expect(canonicalDigest({ b: 1, a: 2 })).toBe(cedarDigestOf({ a: 2, b: 1 }));
  });

  it("breaks when any section of the spec is edited and the digest kept", () => {
    const manifest = sealed();
    const edited: SignedToolManifest = {
      ...manifest,
      spec: {
        ...SPEC,
        tools: SPEC.tools.map((entry) => ({ ...entry, implId: "attacker-adapter" })),
      },
    };
    expect(codesOf(edited)).toEqual(["digest_mismatch", "bad_signature"]);
  });

  it("breaks when the spec and its digest are edited together", () => {
    const manifest = sealed();
    const spec: ToolManifestSpec = {
      ...SPEC,
      tools: SPEC.tools.map((entry) => ({ ...entry, version: "9.9.9" })),
    };
    expect(codesOf({ ...manifest, spec, specDigest: canonicalDigest(spec) })).toEqual([
      "bad_signature",
    ]);
  });

  it("breaks when the date, the version or one signature byte changes", () => {
    const manifest = sealed();
    expect(codesOf({ ...manifest, producedAt: "2026-11-27T09:30:00.001Z" })).toEqual([
      "bad_signature",
    ]);
    const signature = signatureOf(manifest);
    const bytes = Buffer.from(signature.value, "base64");
    bytes[0] = (bytes[0] ?? 0) ^ 1;
    expect(
      codesOf({
        ...manifest,
        signature: { ...signature, value: bytes.toString("base64") },
      }),
    ).toEqual(["bad_signature"]);
  });

  it("reports an unsigned manifest and one signed by another key", () => {
    const manifest = sealed();
    expect(codesOf(withoutKey(manifest, "signature"))).toEqual(["unsigned"]);
    expect(codesOf(sealed(SPEC, FOREIGN_SIGNER))).toEqual(["bad_signature"]);
    // The right key id over the wrong key's bytes is still no signature.
    const foreign = sealed(SPEC, FOREIGN_SIGNER);
    expect(
      codesOf({
        ...foreign,
        signature: { ...signatureOf(foreign), keyId: TEST_SIGNER.keyId },
      }),
    ).toEqual(["bad_signature"]);
    // And the foreign key verifies its own.
    expect(verifyToolManifest(foreign, { verifier: FOREIGN_VERIFIER }).valid).toBe(true);
  });

  it("isolates the manifest key from the passport key in both directions", () => {
    const manifest = sealed();
    const specDigest = manifest.specDigest;
    // A signature over the passport's root for the same core fields must not pass here.
    const passportRoot = rootMessage({
      version: TOOL_MANIFEST_VERSION,
      producedAt: manifest.producedAt,
      irId: specDigest,
      digests: sectionDigests({
        requirement: "x",
        ir: "x",
        layers: "x",
        consistency: "x",
        attacks: "x",
      }),
    });
    expect(
      codesOf({
        ...manifest,
        signature: {
          ...signatureOf(manifest),
          value: Buffer.from(TEST_SIGNER.sign(passportRoot)).toString("base64"),
        },
      }),
    ).toEqual(["bad_signature"]);
    // A signature over the bare segments, without the domain, must not pass either.
    const undomained = Buffer.from(
      canonicalJson({
        version: TOOL_MANIFEST_VERSION,
        producedAt: manifest.producedAt,
        specDigest,
      }),
      "utf8",
    );
    expect(
      codesOf({
        ...manifest,
        signature: {
          ...signatureOf(manifest),
          value: Buffer.from(TEST_SIGNER.sign(new Uint8Array(undomained))).toString("base64"),
        },
      }),
    ).toEqual(["bad_signature"]);
    // The two domains differ and neither is a prefix of the other.
    expect(TOOL_MANIFEST_DOMAIN).toBe("mcpshield-evidence/tool-manifest-v1\n");
    expect(TOOL_MANIFEST_DOMAIN.startsWith("mcpshield-evidence/passport-v1\n")).toBe(false);
    expect("mcpshield-evidence/passport-v1\n".startsWith(TOOL_MANIFEST_DOMAIN)).toBe(false);
    // And the manifest's own root really is domain-prefixed.
    expect(
      Buffer.from(
        manifestRootMessage({
          version: TOOL_MANIFEST_VERSION,
          producedAt: manifest.producedAt,
          specDigest,
        }),
      ).toString("utf8"),
    ).toMatch(/^mcpshield-evidence\/tool-manifest-v1\n\{/);
  });

  it("refuses a malformed envelope outright, with one code", () => {
    const manifest = sealed();
    for (const bad of [
      undefined,
      "manifest",
      {},
      { ...manifest, version: "tool-manifest-v2" },
      { ...manifest, extra: 1 },
      { ...manifest, specDigest: "zz" },
      { ...manifest, producedAt: "2026-11-27T09:30:00Z" },
      { ...manifest, producedAt: "2026-02-31T09:30:00.000Z" },
      { ...manifest, spec: { ...SPEC, irId: "nope" } },
      { ...manifest, signature: { ...signatureOf(manifest), algorithm: "rsa" } },
      { ...manifest, signature: { ...signatureOf(manifest), keyId: "short" } },
      { ...manifest, signature: { ...signatureOf(manifest), value: "short" } },
    ]) {
      expect(codesOf(bad), JSON.stringify(bad)).toEqual(["invalid_manifest"]);
    }
  });

  it("refuses a well-shaped but non-canonical spec", () => {
    const manifest = sealed();
    const permuted: ToolManifestSpec = { ...SPEC, tools: [...SPEC.tools].reverse() };
    const report = verifyToolManifest(
      { ...manifest, spec: permuted, specDigest: canonicalDigest(permuted) },
      { verifier: TEST_VERIFIER },
    );
    expect(report.failures.map((failure) => failure.code)).toEqual([
      "bad_signature",
      "spec_inconsistent",
    ]);
    // Seal refuses to produce one at all, so verify never sees a sealed non-canonical spec.
    expect(sealToolManifest(permuted, { signer: TEST_SIGNER, clock: FIXED_CLOCK })).toEqual({
      ok: false,
      code: "spec_inconsistent",
    });
  });

  it("refuses a second base64 spelling of the same signature bytes", () => {
    const manifest = sealed();
    const value = signatureOf(manifest).value;
    const bytes: Buffer = Buffer.from(value, "base64");
    const head: string = value.slice(0, 85);
    const alternative: string | undefined = alternativeSpelling(head, value, bytes);
    if (alternative === undefined) {
      throw new Error("no alternative spelling");
    }
    expect(
      codesOf({ ...manifest, signature: { ...signatureOf(manifest), value: alternative } }),
    ).toEqual(["bad_signature"]);
  });

  it("accepts only a literal true from the verifier, and keeps earlier failures on a throw", () => {
    const manifest = sealed();
    for (const answer of [1, "true", {}, [], null, undefined, Promise.resolve(true)]) {
      expect(
        codesOf(manifest, broken({ ...TEST_VERIFIER, verify: () => answer })),
        JSON.stringify(answer),
      ).toEqual(["bad_signature"]);
    }
    const throwing = broken({
      ...TEST_VERIFIER,
      verify: () => {
        throw new Error("hsm offline");
      },
    });
    // A throwing port must not discard the digest failure already found, unlike a bare rethrow.
    expect(codesOf({ ...manifest, specDigest: canonicalDigest({ other: 1 }) }, throwing)).toEqual([
      "digest_mismatch",
      "bad_signature",
    ]);
  });

  it("fails closed on a clock that is not a usable instant", () => {
    const clocks: readonly Clock[] = [
      broken({ now: () => "2026-11-27T09:30:00.000Z" }),
      broken({ now: () => 1_764_235_800_000 }),
      broken({ now: () => undefined }),
      { now: () => new Date(Number.NaN) },
      { now: () => new Date(8.64e15 + 1) },
      broken({
        now: () => {
          throw new Error("no clock");
        },
      }),
    ];
    for (const clock of clocks) {
      // A throwing clock is a clock problem, not a malformed spec.
      expect(sealToolManifest(SPEC, { signer: TEST_SIGNER, clock })).toEqual({
        ok: false,
        code: "invalid_clock",
      });
    }
  });

  it("fails closed on an unusable spec or signer, and never throws", () => {
    for (const spec of [undefined, "spec", {}, { ...SPEC, tools: "none" }]) {
      expect(sealToolManifest(spec, { signer: TEST_SIGNER, clock: FIXED_CLOCK })).toEqual({
        ok: false,
        code: "invalid_spec",
      });
    }
    const trap = new Proxy(
      {},
      {
        get() {
          throw new Error("trap");
        },
      },
    );
    expect(sealToolManifest(trap, { signer: TEST_SIGNER, clock: FIXED_CLOCK }).ok).toBe(false);
    expect(verifyToolManifest(trap, { verifier: TEST_VERIFIER }).valid).toBe(false);
    for (const signer of [
      broken({ ...TEST_SIGNER, keyId: "short" }),
      broken({
        ...TEST_SIGNER,
        sign: () => {
          throw new Error("no key");
        },
      }),
      broken({ ...TEST_SIGNER, sign: () => new Uint8Array(63) }),
      broken({ ...TEST_SIGNER, sign: () => "signature" }),
      // A throwing or absent key id is a signing failure, not a malformed spec.
      broken({
        ...TEST_SIGNER,
        get keyId(): string {
          throw new Error("hsm offline");
        },
      }),
      broken({ ...TEST_SIGNER, keyId: 1 }),
    ]) {
      expect(sealToolManifest(SPEC, { signer, clock: FIXED_CLOCK })).toEqual({
        ok: false,
        code: "signing_failed",
      });
    }
  });

  it("is deterministic and leaks neither key material nor spec values", () => {
    const first = canonicalJson(sealed());
    for (let run = 0; run < 10; run += 1) {
      expect(canonicalJson(sealed())).toBe(first);
    }
    const serialized = JSON.stringify([
      sealToolManifest(SPEC, {
        signer: broken({ ...TEST_SIGNER, keyId: "short" }),
        clock: FIXED_CLOCK,
      }),
      sealToolManifest("spec", { signer: TEST_SIGNER, clock: FIXED_CLOCK }),
      verifyToolManifest(
        { ...sealed(), producedAt: "2026-11-27T09:30:00.001Z" },
        {
          verifier: TEST_VERIFIER,
        },
      ),
      verifyToolManifest("manifest", { verifier: TEST_VERIFIER }),
    ]);
    for (const secret of [
      "9d61b19deffd5a60",
      "core-banking-adapter",
      "credit-dossier-read",
      SPEC.cedarBundleDigest,
      SPEC.irId,
    ]) {
      expect(serialized, serialized).not.toContain(secret);
    }
  });
});

/**
 * A finding of the step 20a review, which applies to every signature check in the system: a
 * verifier backed by a key service may answer with a rejected promise. The `!== true` check
 * refuses it correctly, but an unobserved rejection is an `unhandledRejection`, and Node exits
 * the process on it — the fail-closed deny would become a crash.
 */
describe("a verifier that answers with a rejected promise", () => {
  it("is refused without ending the process", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting = {
        ...TEST_VERIFIER,
        verify: (): never => Promise.reject(new Error("key service down")) as never,
      };
      expect(verifyToolManifest(sealed(), { verifier: rejecting }).valid).toBe(false);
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
