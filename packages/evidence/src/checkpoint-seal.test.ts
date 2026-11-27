import {
  canonicalCheckpointRoot,
  CHECKPOINT_DOMAIN,
  CHECKPOINT_VERSION,
  checkpointSchema,
  isCanonicalCheckpoint,
  MAX_CHECKPOINT_SEQUENCE,
  signedCheckpointSchema,
} from "@mcpshield/audit";
import { describe, expect, it } from "vitest";

import { sealCheckpoint } from "./checkpoint-seal";
import { verifyCheckpoint } from "./checkpoint-verify";
import {
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  RFC8032_TEST1,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import type { Clock, Signer } from "./types";

/** Sealing a chain head with the operator's key: the same shape as the passport and the manifest. */

const HEAD = { sequenceNumber: 100, hash: "ab".repeat(32) };

/** Simulates a producer that breaks its type contract. */
function broken(value: unknown): never {
  return value as never;
}

function sealed(
  input: unknown = HEAD,
  signer: Signer = TEST_SIGNER,
): ReturnType<typeof sealCheckpoint> {
  return sealCheckpoint(input, { signer, clock: FIXED_CLOCK });
}

describe("sealCheckpoint", () => {
  it("seals a head into a signed, canonical, frozen checkpoint", () => {
    const result = sealed();
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error(result.code);
    }
    const { signed } = result;
    expect(signed.checkpoint).toEqual({
      version: CHECKPOINT_VERSION,
      sequenceNumber: 100,
      hash: "ab".repeat(32),
      recordedAt: "2026-11-27T09:30:00.000Z",
    });
    expect(signedCheckpointSchema.safeParse(signed).success).toBe(true);
    expect(isCanonicalCheckpoint(signed.checkpoint)).toBe(true);
    expect(signed.signature.keyId).toBe(TEST_SIGNER.keyId);
    expect(signed.signature.algorithm).toBe("ed25519");
    expect(Object.isFrozen(signed)).toBe(true);
    expect(Object.isFrozen(signed.checkpoint)).toBe(true);
    // And it verifies with the matching public key.
    expect(verifyCheckpoint(signed, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
  });

  it("reproduces the RFC 8032 key's signature over the same root, every time", () => {
    const first = sealed();
    if (!first.ok) {
      throw new Error(first.code);
    }
    for (let run = 0; run < 10; run += 1) {
      const again = sealed();
      if (!again.ok) {
        throw new Error(again.code);
      }
      expect(again.signed.signature.value).toBe(first.signed.signature.value);
    }
    // Ed25519 is deterministic, so the signature is a function of the root alone.
    expect(
      Buffer.from(TEST_SIGNER.sign(canonicalCheckpointRoot(first.signed.checkpoint))).toString(
        "base64url",
      ),
    ).toBe(first.signed.signature.value);
    expect(RFC8032_TEST1.publicKey).toMatch(/^[0-9a-f]{64}$/);
  });

  it("signs the domain-prefixed root and nothing else", () => {
    const result = sealed();
    if (!result.ok) {
      throw new Error(result.code);
    }
    const root = Buffer.from(canonicalCheckpointRoot(result.signed.checkpoint)).toString("utf8");
    expect(root.startsWith(CHECKPOINT_DOMAIN)).toBe(true);
    expect(CHECKPOINT_DOMAIN).toBe("mcpshield-audit/checkpoint-v1\n");
  });

  it("refuses a head that is not a usable chain head", () => {
    for (const input of [
      undefined,
      "head",
      {},
      { sequenceNumber: 100 },
      { hash: "ab".repeat(32) },
      { ...HEAD, extra: 1 },
      { ...HEAD, sequenceNumber: 0 },
      { ...HEAD, sequenceNumber: -1 },
      { ...HEAD, sequenceNumber: 1.5 },
      { ...HEAD, sequenceNumber: MAX_CHECKPOINT_SEQUENCE + 2 },
      { ...HEAD, hash: "AB".repeat(32) },
      { ...HEAD, hash: "ab".repeat(31) },
    ]) {
      expect(
        sealCheckpoint(input, { signer: TEST_SIGNER, clock: FIXED_CLOCK }),
        JSON.stringify(input),
      ).toEqual({ ok: false, code: "invalid_input" });
    }
  });

  it("never throws on a hostile input, and refuses it", () => {
    const trap = new Proxy(
      {},
      {
        get() {
          throw new Error("trap");
        },
      },
    );
    const attempt = (): unknown =>
      sealCheckpoint(trap, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
    expect(attempt).not.toThrow();
    expect(sealCheckpoint(trap, { signer: TEST_SIGNER, clock: FIXED_CLOCK }).ok).toBe(false);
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
      expect(sealCheckpoint(HEAD, { signer: TEST_SIGNER, clock })).toEqual({
        ok: false,
        code: "invalid_clock",
      });
    }
  });

  it("fails closed on a signer that cannot produce 64 bytes with a usable key id", () => {
    for (const signer of [
      broken({ ...TEST_SIGNER, keyId: "short" }),
      broken({ ...TEST_SIGNER, keyId: TEST_SIGNER.keyId.toUpperCase() }),
      broken({ ...TEST_SIGNER, keyId: 1 }),
      broken({
        ...TEST_SIGNER,
        get keyId(): string {
          throw new Error("hsm offline");
        },
      }),
      broken({
        ...TEST_SIGNER,
        sign: () => {
          throw new Error("no key");
        },
      }),
      broken({ ...TEST_SIGNER, sign: () => new Uint8Array(63) }),
      broken({ ...TEST_SIGNER, sign: () => "signature" }),
    ]) {
      expect(sealed(HEAD, signer)).toEqual({ ok: false, code: "signing_failed" });
    }
    // A different operator key seals fine; it simply will not verify with ours.
    const foreign = sealed(HEAD, FOREIGN_SIGNER);
    expect(foreign.ok).toBe(true);
    if (!foreign.ok) {
      throw new Error(foreign.code);
    }
    expect(verifyCheckpoint(foreign.signed, { verifier: TEST_VERIFIER }).valid).toBe(false);
  });

  it("never seals something verify would refuse", () => {
    const result = sealed();
    if (!result.ok) {
      throw new Error(result.code);
    }
    expect(checkpointSchema.safeParse(result.signed.checkpoint).success).toBe(true);
    expect(verifyCheckpoint(result.signed, { verifier: TEST_VERIFIER }).valid).toBe(true);
  });
});
