import {
  canonicalCheckpointRoot,
  type CheckpointSigner,
  type CheckpointVerifier,
  type SignedCheckpoint,
  signedCheckpointSchema,
} from "@mcpshield/audit";
import { describe, expect, it } from "vitest";

import { sealCheckpoint } from "./checkpoint-seal";
import { verifyCheckpoint } from "./checkpoint-verify";
import { FIXED_CLOCK, TEST_SIGNER, TEST_VERIFIER } from "./test-support";
import type { Signer, Verifier } from "./types";

/**
 * The seam between the two packages. `@mcpshield/audit` owns the canonical checkpoint and the
 * signed root but no cryptography; this package owns the Ed25519 key but no chain. The ports it
 * passes across that seam must stay the same shape, and a checkpoint must survive the trip a
 * regulator actually makes: signed here, written to a file, read back, verified offline.
 */

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const HEAD = { sequenceNumber: 4_096, hash: "9f".repeat(32) };

describe("checkpoints across the audit/evidence seam", () => {
  it("survives a file round-trip and verifies offline", () => {
    const result = sealCheckpoint(HEAD, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
    if (!result.ok) {
      throw new Error(result.code);
    }
    // What an operator keeps: JSON on disk, delivered out of band. Key order is not preserved.
    const onDisk = JSON.stringify({
      signature: result.signed.signature,
      checkpoint: {
        recordedAt: result.signed.checkpoint.recordedAt,
        hash: result.signed.checkpoint.hash,
        sequenceNumber: result.signed.checkpoint.sequenceNumber,
        version: result.signed.checkpoint.version,
      },
    });
    const readBack: unknown = JSON.parse(onDisk);
    expect(signedCheckpointSchema.safeParse(readBack).success).toBe(true);
    expect(verifyCheckpoint(readBack, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    // The signed root is a function of content, not of key order.
    const parsed = signedCheckpointSchema.parse(readBack);
    expect(Buffer.from(canonicalCheckpointRoot(parsed.checkpoint)).toString("hex")).toBe(
      Buffer.from(canonicalCheckpointRoot(result.signed.checkpoint)).toString("hex"),
    );
  });

  it("refuses a file whose head was edited after signing", () => {
    const result = sealCheckpoint(HEAD, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
    if (!result.ok) {
      throw new Error(result.code);
    }
    // The tampering a database owner would attempt: claim an earlier head so a truncated chain
    // matches. The signature does not survive it.
    const tampered: SignedCheckpoint = {
      ...result.signed,
      checkpoint: { ...result.signed.checkpoint, sequenceNumber: 2_048 },
    };
    expect(verifyCheckpoint(tampered, { verifier: TEST_VERIFIER })).toEqual({
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    });
    // Nor does editing the hash alone.
    expect(
      verifyCheckpoint(
        { ...result.signed, checkpoint: { ...result.signed.checkpoint, hash: "00".repeat(32) } },
        { verifier: TEST_VERIFIER },
      ).valid,
    ).toBe(false);
  });

  it("holds the two packages' signing ports in one shape", () => {
    // Drift between the key-holding port here and the chain-writing port there fails
    // `pnpm typecheck`, not merely this test.
    const signersMatch: Same<Signer, CheckpointSigner> = true;
    const verifiersMatch: Same<Verifier, CheckpointVerifier> = true;
    expect([signersMatch, verifiersMatch]).toEqual([true, true]);
    // And the real ports are usable as the writer's, which is how the seam is crossed.
    const asWriterSigner: CheckpointSigner = TEST_SIGNER;
    const asWriterVerifier: CheckpointVerifier = TEST_VERIFIER;
    expect(asWriterSigner.keyId).toBe(asWriterVerifier.keyId);
    expect(asWriterSigner.algorithm).toBe("ed25519");
  });
});
