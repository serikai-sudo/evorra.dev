import {
  canonicalCheckpointRoot,
  CHECKPOINT_VERSION,
  type SignedCheckpoint,
} from "@mcpshield/audit";
import { manifestRootMessage, TOOL_MANIFEST_VERSION } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { sealCheckpoint } from "./checkpoint-seal";
import { verifyCheckpoint } from "./checkpoint-verify";
import { rootMessage, sectionDigests } from "./seal";
import {
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  FOREIGN_VERIFIER,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";

/**
 * Verifying a checkpoint: nothing the producer wrote is taken on trust, and the one operator key
 * shared with the passport and the tool manifest is separated only by the domain prefix — so a
 * signature from either of those must not pass here.
 */

const HEAD = { sequenceNumber: 100, hash: "ab".repeat(32) };

function sealed(): SignedCheckpoint {
  const result = sealCheckpoint(HEAD, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.signed;
}

function codesOf(input: unknown, verifier = TEST_VERIFIER): readonly string[] {
  return verifyCheckpoint(input, { verifier }).failures.map((failure) => failure.code);
}

/** Simulates a verifier that breaks its type contract. */
function broken(value: unknown): never {
  return value as never;
}

describe("verifyCheckpoint", () => {
  it("accepts a genuine checkpoint and nothing less", () => {
    expect(verifyCheckpoint(sealed(), { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
  });

  it("breaks when any signed field is edited and the signature kept", () => {
    const signed = sealed();
    const edits: readonly Partial<SignedCheckpoint["checkpoint"]>[] = [
      { sequenceNumber: 101 },
      { hash: "cd".repeat(32) },
      { recordedAt: "2026-11-27T09:30:00.001Z" },
    ];
    for (const edit of edits) {
      expect(
        codesOf({ ...signed, checkpoint: { ...signed.checkpoint, ...edit } }),
        JSON.stringify(edit),
      ).toEqual(["bad_signature"]);
    }
    // A different version is not even a checkpoint.
    expect(
      codesOf({ ...signed, checkpoint: { ...signed.checkpoint, version: "checkpoint-v2" } }),
    ).toEqual(["invalid_checkpoint"]);
  });

  it("breaks on a flipped signature byte, a foreign key and a swapped key id", () => {
    const signed = sealed();
    const bytes = Buffer.from(signed.signature.value, "base64url");
    bytes[0] = (bytes[0] ?? 0) ^ 1;
    expect(
      codesOf({
        ...signed,
        signature: { ...signed.signature, value: bytes.toString("base64url") },
      }),
    ).toEqual(["bad_signature"]);
    // Sealed by another operator: refused here, accepted by its own key.
    const foreign = sealCheckpoint(HEAD, { signer: FOREIGN_SIGNER, clock: FIXED_CLOCK });
    if (!foreign.ok) {
      throw new Error(foreign.code);
    }
    expect(codesOf(foreign.signed)).toEqual(["bad_signature"]);
    expect(verifyCheckpoint(foreign.signed, { verifier: FOREIGN_VERIFIER }).valid).toBe(true);
    // The right key id over the wrong key's bytes is still no signature.
    expect(
      codesOf({
        ...foreign.signed,
        signature: { ...foreign.signed.signature, keyId: TEST_SIGNER.keyId },
      }),
    ).toEqual(["bad_signature"]);
  });

  it("refuses a passport or manifest signature presented as a checkpoint", () => {
    const signed = sealed();
    const digests = sectionDigests({
      requirement: "x",
      ir: "x",
      layers: "x",
      consistency: "x",
      attacks: "x",
    });
    // Both other artifacts are signed by the same key, with their own prefixes.
    const foreignRoots: readonly Uint8Array[] = [
      rootMessage({
        version: "passport-v1",
        producedAt: signed.checkpoint.recordedAt,
        irId: signed.checkpoint.hash,
        digests,
      }),
      manifestRootMessage({
        version: TOOL_MANIFEST_VERSION,
        producedAt: signed.checkpoint.recordedAt,
        specDigest: signed.checkpoint.hash,
      }),
      // And the same checkpoint body with no prefix at all.
      new Uint8Array(
        Buffer.from(
          Buffer.from(canonicalCheckpointRoot(signed.checkpoint))
            .toString("utf8")
            .replace("mcpshield-audit/checkpoint-v1\n", ""),
          "utf8",
        ),
      ),
    ];
    for (const root of foreignRoots) {
      expect(
        codesOf({
          ...signed,
          signature: {
            ...signed.signature,
            value: Buffer.from(TEST_SIGNER.sign(root)).toString("base64url"),
          },
        }),
      ).toEqual(["bad_signature"]);
    }
    expect(CHECKPOINT_VERSION).toBe("checkpoint-v1");
  });

  it("refuses a second base64url spelling of the same signature bytes", () => {
    const signed = sealed();
    const value = signed.signature.value;
    const bytes = Buffer.from(value, "base64url");
    const head = value.slice(0, 85);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let found = 0;
    for (let index = 0; index < alphabet.length; index += 1) {
      const candidate = `${head}${alphabet.charAt(index)}`;
      if (candidate !== value && Buffer.from(candidate, "base64url").equals(bytes)) {
        found += 1;
        expect(
          codesOf({ ...signed, signature: { ...signed.signature, value: candidate } }),
          candidate,
        ).toEqual(["bad_signature"]);
      }
    }
    expect(found).toBeGreaterThan(0);
  });

  it("accepts only a literal true from the verifier", () => {
    const signed = sealed();
    for (const answer of [1, "true", {}, [], null, undefined, Promise.resolve(true)]) {
      expect(
        codesOf(signed, broken({ ...TEST_VERIFIER, verify: () => answer })),
        JSON.stringify(answer),
      ).toEqual(["bad_signature"]);
    }
  });

  it("contains a throwing verifier without losing it", () => {
    const signed = sealed();
    const throwing = broken({
      ...TEST_VERIFIER,
      verify: () => {
        throw new Error("hsm offline");
      },
    });
    const report = verifyCheckpoint(signed, { verifier: throwing });
    expect(report).toEqual({
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    });
  });

  it("refuses a malformed envelope outright and never throws", () => {
    const signed = sealed();
    const malformed: readonly unknown[] = [
      undefined,
      "checkpoint",
      {},
      { checkpoint: signed.checkpoint },
      { ...signed, extra: 1 },
      { ...signed, signature: { ...signed.signature, algorithm: "rsa" } },
      { ...signed, signature: { ...signed.signature, keyId: "short" } },
      { ...signed, signature: { ...signed.signature, value: "short" } },
      { ...signed, checkpoint: { ...signed.checkpoint, recordedAt: "2026-02-31T09:30:00.000Z" } },
      // Labelled by index, not stringified: this one's trap fires on any property read.
      new Proxy(
        {},
        {
          get() {
            throw new Error("trap");
          },
        },
      ),
    ];
    for (const [index, bad] of malformed.entries()) {
      const attempt = (): unknown => verifyCheckpoint(bad, { verifier: TEST_VERIFIER });
      expect(attempt, String(index)).not.toThrow();
      expect(verifyCheckpoint(bad, { verifier: TEST_VERIFIER }).valid, String(index)).toBe(false);
    }
    // Leaks nothing: failures carry fixed codes only.
    const serialized = JSON.stringify(verifyCheckpoint(signed, { verifier: FOREIGN_VERIFIER }));
    for (const secret of [signed.checkpoint.hash, signed.signature.value, TEST_SIGNER.keyId]) {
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
      expect(verifyCheckpoint(sealed(), { verifier: rejecting }).valid).toBe(false);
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
