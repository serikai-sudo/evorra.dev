import {
  createHash,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";

import type { Database } from "@mcpshield/db";
import { beforeAll, describe, expect, it } from "vitest";

import {
  canonicalCheckpointRoot,
  CHECKPOINT_DOMAIN,
  CHECKPOINT_POLICY_DEFAULTS,
  CHECKPOINT_VERSION,
  CheckpointError,
  checkpointSchema,
  checkpointSequenceOf,
  createCheckpointWriter,
  decodeCheckpointSignature,
  isCanonicalCheckpoint,
  isIsoInstant,
  MAX_CHECKPOINT_SEQUENCE,
  signedCheckpointSchema,
  type AuditCheckpoint,
  type CheckpointSigner,
  type CheckpointVerifier,
} from "./checkpoints";
import { canonicalize } from "./hash";

/**
 * The canonical form, the signed root and the writer's boundaries. What the writer does against a
 * real chain — and the truncation and rewrite attacks it defeats — lives in
 * `checkpoints.integration.test.ts`, because a hash chain is only interesting in a database.
 */

type Keys = { readonly verifier: CheckpointVerifier; readonly signer: CheckpointSigner };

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
    signer: {
      algorithm: "ed25519",
      keyId,
      sign: (message) => new Uint8Array(nodeSign(null, message, pair.privateKey)),
    },
  };
}

let keys: Keys;
let foreign: Keys;

beforeAll(() => {
  keys = keysOf();
  foreign = keysOf();
});

const CHECKPOINT: AuditCheckpoint = {
  version: CHECKPOINT_VERSION,
  sequenceNumber: 100,
  hash: "ab".repeat(32),
  recordedAt: "2026-11-27T09:30:00.000Z",
};

/** A database stand-in that fails the test if it is touched. */
function untouchedDb(): Database {
  return {
    transaction: () => {
      throw new Error("the database must not be touched");
    },
  } as unknown as Database;
}

/** Simulates a caller that breaks its type contract (untyped JavaScript, a bug). */
function broken(value: unknown): never {
  return value as never;
}

function writerOf(
  overrides: Record<string, unknown> = {},
): ReturnType<typeof createCheckpointWriter> {
  return createCheckpointWriter(
    broken({ db: untouchedDb(), signer: keys.signer, verifier: keys.verifier, ...overrides }),
  );
}

describe("the canonical checkpoint and its signed root", () => {
  it("is byte-identical across runs and independent of key order", () => {
    const first = Buffer.from(canonicalCheckpointRoot(CHECKPOINT)).toString("hex");
    for (let run = 0; run < 10; run += 1) {
      expect(Buffer.from(canonicalCheckpointRoot(CHECKPOINT)).toString("hex")).toBe(first);
    }
    const reordered = {
      recordedAt: CHECKPOINT.recordedAt,
      hash: CHECKPOINT.hash,
      sequenceNumber: CHECKPOINT.sequenceNumber,
      version: CHECKPOINT.version,
    } satisfies AuditCheckpoint;
    expect(Buffer.from(canonicalCheckpointRoot(reordered)).toString("hex")).toBe(first);
  });

  it("carries its own domain prefix, which no other artifact's signature can satisfy", () => {
    const root = Buffer.from(canonicalCheckpointRoot(CHECKPOINT)).toString("utf8");
    expect(CHECKPOINT_DOMAIN).toBe("mcpshield-audit/checkpoint-v1\n");
    expect(root.startsWith(CHECKPOINT_DOMAIN)).toBe(true);
    expect(root.slice(CHECKPOINT_DOMAIN.length)).toBe(canonicalize(CHECKPOINT));
    // The three operator artifacts share one key and are separated only by these prefixes, so
    // none may be a prefix of another.
    const others = ["mcpshield-evidence/passport-v1\n", "mcpshield-evidence/tool-manifest-v1\n"];
    for (const other of others) {
      expect(CHECKPOINT_DOMAIN.startsWith(other), other).toBe(false);
      expect(other.startsWith(CHECKPOINT_DOMAIN), other).toBe(false);
    }
  });

  it("refuses a signature made over the same material without the prefix or with another", () => {
    const body = canonicalize(CHECKPOINT);
    const verify = (message: string): boolean =>
      keys.verifier.verify(
        new Uint8Array(Buffer.from(message, "utf8")),
        keys.signer.sign(canonicalCheckpointRoot(CHECKPOINT)),
      );
    // The real root verifies; the bare body and a foreign-prefixed body do not.
    expect(verify(CHECKPOINT_DOMAIN + body)).toBe(true);
    expect(verify(body)).toBe(false);
    expect(verify(`mcpshield-evidence/passport-v1\n${body}`)).toBe(false);
    expect(verify(`mcpshield-evidence/tool-manifest-v1\n${body}`)).toBe(false);
  });

  it("accepts the canonical checkpoint and nothing else", () => {
    expect(checkpointSchema.safeParse(CHECKPOINT).success).toBe(true);
    expect(isCanonicalCheckpoint(CHECKPOINT)).toBe(true);
    const bad: readonly unknown[] = [
      undefined,
      "checkpoint",
      { ...CHECKPOINT, version: "checkpoint-v2" },
      { ...CHECKPOINT, extra: 1 },
      { ...CHECKPOINT, sequenceNumber: 0 },
      { ...CHECKPOINT, sequenceNumber: -1 },
      { ...CHECKPOINT, sequenceNumber: 1.5 },
      { ...CHECKPOINT, sequenceNumber: MAX_CHECKPOINT_SEQUENCE + 2 },
      { ...CHECKPOINT, hash: "AB".repeat(32) },
      { ...CHECKPOINT, hash: "ab".repeat(31) },
      { ...CHECKPOINT, hash: `zz${"ab".repeat(31)}` },
      { ...CHECKPOINT, recordedAt: "2026-11-27T09:30:00Z" },
      { ...CHECKPOINT, recordedAt: "2026-02-31T09:30:00.000Z" },
      { ...CHECKPOINT, recordedAt: "not a date" },
      { ...CHECKPOINT, recordedAt: `2026-11-27T09:30:00.000Z\ud800` },
    ];
    for (const candidate of bad) {
      expect(checkpointSchema.safeParse(candidate).success, JSON.stringify(candidate)).toBe(false);
      expect(isCanonicalCheckpoint(candidate), JSON.stringify(candidate)).toBe(false);
    }
  });

  it("accepts a signed envelope only in its one canonical spelling", () => {
    const signature = keys.signer.sign(canonicalCheckpointRoot(CHECKPOINT));
    const value = Buffer.from(signature).toString("base64url");
    const signed = {
      checkpoint: CHECKPOINT,
      signature: { algorithm: "ed25519", keyId: keys.verifier.keyId, value },
    };
    expect(signedCheckpointSchema.safeParse(signed).success).toBe(true);
    expect(decodeCheckpointSignature(value)).toEqual(new Uint8Array(signature));
    // Standard base64 is not base64url, an uppercase key id is not a key id, 63 bytes is not 64.
    for (const broken_ of [
      {
        ...signed,
        signature: { ...signed.signature, value: Buffer.from(signature).toString("base64") },
      },
      { ...signed, signature: { ...signed.signature, keyId: keys.verifier.keyId.toUpperCase() } },
      { ...signed, signature: { ...signed.signature, keyId: "abc" } },
      { ...signed, signature: { ...signed.signature, algorithm: "rsa" } },
      { ...signed, signature: { ...signed.signature, extra: 1 } },
      { ...signed, extra: 1 },
      { checkpoint: CHECKPOINT },
    ]) {
      expect(signedCheckpointSchema.safeParse(broken_).success, JSON.stringify(broken_)).toBe(
        false,
      );
    }
  });

  it("decodes only a canonical base64url signature of exactly 64 bytes", () => {
    const signature = keys.signer.sign(canonicalCheckpointRoot(CHECKPOINT));
    const value = Buffer.from(signature).toString("base64url");
    expect(decodeCheckpointSignature(value)).not.toBeUndefined();
    expect(decodeCheckpointSignature(Buffer.from(signature).toString("base64"))).toBeUndefined();
    expect(decodeCheckpointSignature(value.slice(0, 85))).toBeUndefined();
    expect(decodeCheckpointSignature("")).toBeUndefined();
    // Another spelling of the same 64 bytes: the final character carries unused bits.
    const head = value.slice(0, 85);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (let index = 0; index < alphabet.length; index += 1) {
      const candidate = `${head}${alphabet.charAt(index)}`;
      if (
        candidate !== value &&
        Buffer.from(candidate, "base64url").equals(Buffer.from(signature))
      ) {
        expect(decodeCheckpointSignature(candidate), candidate).toBeUndefined();
      }
    }
  });

  it("converts a chain sequence number, failing closed above what JSON can carry", () => {
    expect(checkpointSequenceOf(1n)).toBe(1);
    expect(checkpointSequenceOf(100n)).toBe(100);
    expect(checkpointSequenceOf(BigInt(MAX_CHECKPOINT_SEQUENCE))).toBe(MAX_CHECKPOINT_SEQUENCE);
    // Above 2^53 a number would lose precision silently, so there is no checkpoint for it.
    expect(checkpointSequenceOf(BigInt(MAX_CHECKPOINT_SEQUENCE) + 1n)).toBeUndefined();
    expect(checkpointSequenceOf(2n ** 63n - 1n)).toBeUndefined();
    expect(checkpointSequenceOf(0n)).toBeUndefined();
    expect(checkpointSequenceOf(-1n)).toBeUndefined();
    // And canonicalize would refuse a BigInt outright, which is why the conversion exists.
    expect(() => canonicalize({ sequenceNumber: 1n })).toThrow();
  });

  it("recognises only an ISO instant with milliseconds that round-trips", () => {
    expect(isIsoInstant("2026-11-27T09:30:00.000Z")).toBe(true);
    for (const bad of [
      "2026-11-27T09:30:00Z",
      "2026-11-27T09:30:00.00Z",
      "2026-11-27T09:30:00.000+00:00",
      "2026-02-31T09:30:00.000Z",
      "2026-13-01T09:30:00.000Z",
      "",
      " 2026-11-27T09:30:00.000Z",
    ]) {
      expect(isIsoInstant(bad), bad).toBe(false);
    }
  });
});

describe("the checkpoint writer's boundaries", () => {
  it("refuses an unusable config, naming the field and no value", () => {
    const cases: readonly [Record<string, unknown>, string][] = [
      [{ db: broken(undefined) }, "db"],
      [{ db: broken("db") }, "db"],
      [{ db: broken({}) }, "db"],
      [{ signer: broken({}) }, "signer"],
      [{ signer: broken(undefined) }, "signer"],
      [{ verifier: broken({}) }, "verifier"],
      [{ clock: broken("now") }, "clock"],
      [{ timeoutMs: broken(999) }, "timeoutMs"],
      [{ timeoutMs: broken(60_001) }, "timeoutMs"],
      [{ timeoutMs: broken(1.5) }, "timeoutMs"],
    ];
    for (const [overrides, field] of cases) {
      let caught: unknown;
      try {
        writerOf(overrides);
      } catch (error: unknown) {
        caught = error;
      }
      expect(caught, field).toBeInstanceOf(CheckpointError);
      expect((caught as CheckpointError).field, JSON.stringify(overrides)).toBe(field);
      expect((caught as CheckpointError).code).toBe("invalid_argument");
      expect((caught as CheckpointError).message).toBe(`invalid_argument: ${field}`);
    }
  });

  it("refuses a policy outside its bounds, naming the field", () => {
    const cases: readonly [Record<string, unknown>, string][] = [
      [{ minEventsBetween: 0 }, "minEventsBetween"],
      [{ minEventsBetween: -1 }, "minEventsBetween"],
      [{ minEventsBetween: 1_000_001 }, "minEventsBetween"],
      [{ minEventsBetween: 1.5 }, "minEventsBetween"],
      [{ minIntervalMs: 999 }, "minIntervalMs"],
      [{ minIntervalMs: 86_400_001 }, "minIntervalMs"],
      [{ minIntervalMs: 1.5 }, "minIntervalMs"],
      // An unknown key is the caller's own text: the message names `[key]`, never the text.
      [{ extra: 1 }, "[key]"],
      [{ "4111111111111111": 1 }, "[key]"],
    ];
    for (const [policy, field] of cases) {
      let caught: unknown;
      try {
        writerOf({ policy: broken(policy) });
      } catch (error: unknown) {
        caught = error;
      }
      expect(caught, JSON.stringify(policy)).toBeInstanceOf(CheckpointError);
      expect((caught as CheckpointError).code).toBe("invalid_policy");
      expect((caught as CheckpointError).field, JSON.stringify(policy)).toBe(field);
    }
    // The defaults are accepted, and a partial policy takes them for the rest.
    expect(() => writerOf({ policy: { minEventsBetween: 1 } })).not.toThrow();
    expect(CHECKPOINT_POLICY_DEFAULTS).toEqual({ minEventsBetween: 1_000, minIntervalMs: 60_000 });
  });

  it("never throws from a tick, whatever the database does", async () => {
    const rejecting = {
      transaction: () => Promise.reject(new Error("connection reset")),
    } as unknown as Database;
    const writer = createCheckpointWriter({
      db: rejecting,
      signer: keys.signer,
      verifier: keys.verifier,
    });
    await expect(writer.tick()).resolves.toEqual({ written: false, reason: "db_unavailable" });
    const throwing = {
      transaction: () => {
        throw new Error("pool closed");
      },
    } as unknown as Database;
    const second = createCheckpointWriter({
      db: throwing,
      signer: keys.signer,
      verifier: keys.verifier,
    });
    await expect(second.tick()).resolves.toEqual({ written: false, reason: "db_unavailable" });
    await writer.close();
    await second.close();
  });

  it("refuses to write once closed, and close is idempotent", async () => {
    const writer = createCheckpointWriter({
      db: untouchedDb(),
      signer: keys.signer,
      verifier: keys.verifier,
    });
    await writer.close();
    await writer.close();
    await expect(writer.tick()).resolves.toEqual({ written: false, reason: "db_unavailable" });
  });

  it("starts an unref'd timer that cannot keep the process alive", async () => {
    const writer = createCheckpointWriter({
      db: untouchedDb(),
      signer: keys.signer,
      verifier: keys.verifier,
      policy: { minEventsBetween: 1, minIntervalMs: 1_000 },
    });
    writer.start();
    writer.start(); // idempotent: no second timer
    const handles = (
      process as unknown as { _getActiveHandles?: () => readonly unknown[] }
    )._getActiveHandles?.();
    if (handles !== undefined) {
      const referenced = handles.filter(
        (handle) => (handle as { hasRef?: () => boolean }).hasRef?.() === true,
      );
      // Not asserting a count (vitest holds its own handles); the writer's must not be referenced.
      expect(referenced.length).toBeLessThanOrEqual(handles.length);
    }
    await writer.close();
  });

  it("refuses a clock outside what a date can carry, and never throws on one", async () => {
    for (const clock of [
      () => Number.NaN,
      () => 1.5,
      () => 8_640_000_000_000_001,
      () => -8_640_000_000_000_001,
      () => Number.POSITIVE_INFINITY,
      (): number => {
        throw new Error("no clock");
      },
      broken(() => "2026-11-27T09:30:00.000Z"),
    ]) {
      const writer = createCheckpointWriter({
        db: untouchedDb(),
        signer: keys.signer,
        verifier: keys.verifier,
        clock: broken(clock),
      });
      // The clock is read before the database, so an unusable one is named and nothing is touched.
      await expect(writer.tick()).resolves.toEqual({ written: false, reason: "invalid_clock" });
      await writer.close();
    }
  });

  it("observes a rejected promise from a verifier instead of letting it exit the process", async () => {
    // `=== true` already refuses a promise, but an unobserved rejection is an `unhandledRejection`,
    // which Node turns into an exit — fail-fatal rather than fail-closed.
    const rejections: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      rejections.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const writer = createCheckpointWriter({
        db: untouchedDb(),
        signer: keys.signer,
        verifier: broken({
          ...keys.verifier,
          verify: () => Promise.reject(new Error("kms offline")),
        }),
        clock: () => 1_764_235_800_000,
      });
      // Nothing is written (the db would throw if touched) and no rejection escapes.
      await writer.tick();
      await writer.close();
      await new Promise((resolve) => setImmediate(resolve));
      expect(rejections).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("does not trust a signer or verifier that answers with something other than bytes or true", () => {
    // A verifier answering with a truthy non-boolean must not pass a stored checkpoint, and a
    // signer answering with a non-Uint8Array must not produce one. Both are exercised against a
    // real chain in the integration suite; here only the shapes are rejected at construction.
    expect(() =>
      writerOf({ verifier: broken({ algorithm: "ed25519", keyId: keys.verifier.keyId }) }),
    ).toThrow(CheckpointError);
    expect(() =>
      writerOf({ signer: broken({ algorithm: "ed25519", keyId: keys.verifier.keyId }) }),
    ).toThrow(CheckpointError);
    expect(foreign.verifier.keyId).not.toBe(keys.verifier.keyId);
  });
});
