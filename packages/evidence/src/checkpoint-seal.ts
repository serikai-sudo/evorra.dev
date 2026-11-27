import {
  canonicalCheckpointRoot,
  CHECKPOINT_VERSION,
  checkpointSchema,
  isCanonicalCheckpoint,
  isIsoInstant,
  MAX_CHECKPOINT_SEQUENCE,
  type AuditCheckpoint,
  type SignedCheckpoint,
} from "@mcpshield/audit";
import { z } from "zod";

import { freezeDeep, snapshotPlain } from "./snapshot";
import type { Clock, Signer } from "./types";

/**
 * Sealing an audit checkpoint: a chain head becomes a dated, signed statement that this head
 * existed. Domain 22 — a hash chain holds no secret, so whoever can write to `audit_events` can
 * recompute it, and a truncated tail, an emptied table or a rebuilt chain all verify as genuine.
 * A signed checkpoint is the key the chain lacks, kept outside the database.
 *
 * The signature covers a domain prefix plus the canonical JSON of the checkpoint. The prefix is
 * `mcpshield-audit/checkpoint-v1\n`, so the one operator key that signs passports, tool manifests
 * and checkpoints cannot have a signature of one presented as a signature of another. The
 * canonical form, its schema and the signed root live in `@mcpshield/audit`, which also writes
 * checkpoints, so the producer and the verifier cannot drift apart. Never throws.
 */

const KEY_ID = /^[0-9a-f]{32}$/;
const SIGNATURE_LENGTH = 64;

/** The chain head to seal; `version` and `recordedAt` are supplied here. */
export type CheckpointInput = {
  readonly sequenceNumber: number;
  readonly hash: string;
};

const inputSchema = z.strictObject({
  sequenceNumber: z.int().min(1).max(MAX_CHECKPOINT_SEQUENCE),
  hash: z.string().regex(/^[0-9a-f]{64}$/),
}) satisfies z.ZodType<CheckpointInput>;

export type CheckpointSealErrorCode = "invalid_input" | "invalid_clock" | "signing_failed";

export type CheckpointSealResult =
  | { readonly ok: true; readonly signed: SignedCheckpoint }
  | { readonly ok: false; readonly code: CheckpointSealErrorCode };

/** Seals a chain head with the operator's key. Never throws. */
export function sealCheckpoint(
  input: unknown,
  deps: { readonly signer: Signer; readonly clock: Clock },
): CheckpointSealResult {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_input" };
    }
    const parsed = inputSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_input" };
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
    const recordedAt = now.toISOString();
    if (!isIsoInstant(recordedAt)) {
      return { ok: false, code: "invalid_clock" };
    }
    const checkpoint: AuditCheckpoint = {
      version: CHECKPOINT_VERSION,
      sequenceNumber: parsed.data.sequenceNumber,
      hash: parsed.data.hash,
      recordedAt,
    };
    // Never sign what verify would refuse.
    if (!checkpointSchema.safeParse(checkpoint).success || !isCanonicalCheckpoint(checkpoint)) {
      return { ok: false, code: "invalid_input" };
    }
    // The signer is read once and inside the guard: a throwing or shifting getter is a signing
    // failure, not a malformed input.
    let keyId: unknown;
    let signature: unknown;
    try {
      keyId = deps.signer.keyId;
      if (typeof keyId !== "string" || !KEY_ID.test(keyId)) {
        return { ok: false, code: "signing_failed" };
      }
      signature = deps.signer.sign(canonicalCheckpointRoot(checkpoint));
    } catch {
      return { ok: false, code: "signing_failed" };
    }
    if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LENGTH) {
      return { ok: false, code: "signing_failed" };
    }
    const signed: SignedCheckpoint = {
      checkpoint,
      signature: {
        algorithm: "ed25519",
        keyId,
        value: Buffer.from(signature).toString("base64url"),
      },
    };
    return { ok: true, signed: freezeDeep(signed) };
  } catch {
    return { ok: false, code: "invalid_input" };
  }
}
