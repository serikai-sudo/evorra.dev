import { auditChainLock, auditCheckpoints, auditEvents, type Database } from "@mcpshield/db";
import { desc, eq, sql } from "drizzle-orm";
import { z } from "zod";

import { canonicalize, toHex } from "./hash";

/**
 * Signed checkpoints: the key the hash chain lacks.
 *
 * `verifyAuditChain` recomputes every hash, but a hash chain carries no secret, so anyone who can
 * write to `audit_events` can also rebuild it. A truncated tail, an emptied table and a wholly
 * recomputed chain therefore all verify as genuine unless the caller kept a head of their own. A
 * checkpoint is that head, made portable and unforgeable: `(sequenceNumber, hash, recordedAt)`
 * under the operator's Ed25519 signature, stored in `audit_checkpoints` and in files outside the
 * database.
 *
 * This module holds the canonical form, the signed root and the writer, and no cryptography: the
 * Ed25519 operations live in `@mcpshield/evidence`, which depends on this package (the reverse
 * edge would close a cycle through security-gate). The signer and verifier arrive as ports, whose
 * shapes `@mcpshield/evidence` proves identical to its own with a `Same<>` check.
 */

export const CHECKPOINT_VERSION = "checkpoint-v1";

/** Domain separation: the key that signs checkpoints cannot sign a passport, or the reverse. */
export const CHECKPOINT_DOMAIN = "mcpshield-audit/checkpoint-v1\n";

/** A checkpoint is a signed JSON document, so its sequence number must survive JSON. */
export const MAX_CHECKPOINT_SEQUENCE = Number.MAX_SAFE_INTEGER;

export const CHECKPOINT_POLICY_DEFAULTS = Object.freeze({
  minEventsBetween: 1_000,
  minIntervalMs: 60_000,
} as const);

const DEFAULT_TIMEOUT_MS = 5_000;
const HASH_LENGTH = 32;
const SIGNATURE_LENGTH = 64;
const MAX_TICK_INTERVAL_MS = 5_000;
/**
 * How many stored checkpoints a tick reads to find the newest one this key signed. A bound, so one
 * unverifiable row — which the append-only rules make impossible to delete — cannot stop anchoring
 * for good.
 */
const MAX_CHECKPOINT_SCAN = 64;
/** The largest instant a `Date` represents; `toISOString` throws beyond it. */
const MAX_INSTANT = 8_640_000_000_000_000;

export type AuditCheckpoint = {
  readonly version: "checkpoint-v1";
  /** The `audit_events.sequence_number` this checkpoint pins. */
  readonly sequenceNumber: number;
  /** The chain hash at that sequence number, lowercase hex. */
  readonly hash: string;
  /** ISO 8601 with milliseconds; inside the signed material. */
  readonly recordedAt: string;
};

export type CheckpointSignature = {
  readonly algorithm: "ed25519";
  /** First 32 hex digits of SHA-256 over the signer's public key (SPKI DER). */
  readonly keyId: string;
  /** Base64url of the 64 signature bytes, in its one canonical spelling. */
  readonly value: string;
};

export type SignedCheckpoint = {
  readonly checkpoint: AuditCheckpoint;
  readonly signature: CheckpointSignature;
};

/**
 * Mirrors `Signer` of `@mcpshield/evidence` (the package that owns the key), so this package needs
 * no runtime dependency on it. `checkpoint-integration.test.ts` there proves the shapes identical.
 */
export type CheckpointSigner = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  sign(message: Uint8Array): Uint8Array;
};

/** Mirrors `Verifier` of `@mcpshield/evidence`. */
export type CheckpointVerifier = {
  readonly algorithm: "ed25519";
  readonly keyId: string;
  verify(message: Uint8Array, signature: Uint8Array): boolean;
};

export type CheckpointErrorCode = "invalid_policy" | "invalid_argument";

/** The writer's construction error. The message is the code and a schema field name, never a value. */
export class CheckpointError extends Error {
  public readonly code: CheckpointErrorCode;
  public readonly field: string;

  public constructor(code: CheckpointErrorCode, field: string) {
    super(`${code}: ${field}`);
    this.name = "CheckpointError";
    this.code = code;
    this.field = field;
  }
}

// --- Canonical form ---------------------------------------------------------------------------

const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const KEY_ID = /^[0-9a-f]{32}$/;
const BASE64_URL = /^[A-Za-z0-9_-]{86}$/;

/** An ISO instant with milliseconds that round-trips through `Date`: no impossible dates. */
export function isIsoInstant(value: string): boolean {
  if (!ISO_MILLIS.test(value)) {
    return false;
  }
  const time = new Date(value).getTime();
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

export const checkpointSchema = z.strictObject({
  version: z.literal(CHECKPOINT_VERSION),
  sequenceNumber: z.int().min(1).max(MAX_CHECKPOINT_SEQUENCE),
  hash: z.string().regex(HEX_64),
  recordedAt: z.string().refine(isIsoInstant),
}) satisfies z.ZodType<AuditCheckpoint>;

export const checkpointSignatureSchema = z.strictObject({
  algorithm: z.literal("ed25519"),
  keyId: z.string().regex(KEY_ID),
  value: z.string().regex(BASE64_URL),
}) satisfies z.ZodType<CheckpointSignature>;

export const signedCheckpointSchema = z.strictObject({
  checkpoint: checkpointSchema,
  signature: checkpointSignatureSchema,
}) satisfies z.ZodType<SignedCheckpoint>;

/**
 * Whether a checkpoint is in the one form the writer produces. Unlike a tool manifest it carries no
 * lists, so canonicality is almost entirely the schema's: a safe integer, lowercase hex, and an ISO
 * instant that round-trips. Key order never matters — `canonicalize` sorts.
 */
export function isCanonicalCheckpoint(checkpoint: unknown): boolean {
  const parsed = checkpointSchema.safeParse(checkpoint);
  return parsed.success && canonicalize(parsed.data) === canonicalize(checkpoint);
}

/** The 64 signature bytes, only if `value` is their one canonical base64url spelling. */
export function decodeCheckpointSignature(value: string): Uint8Array | undefined {
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === SIGNATURE_LENGTH && bytes.toString("base64url") === value
    ? new Uint8Array(bytes)
    : undefined;
}

/**
 * The bytes under the signature: the domain prefix plus the canonical JSON of the checkpoint. One
 * function for sealing and for verifying, so the two cannot disagree. Throws
 * `AuditError("non_canonicalizable_payload")` on anything `canonicalize` refuses.
 */
export function canonicalCheckpointRoot(checkpoint: AuditCheckpoint): Uint8Array {
  return new Uint8Array(Buffer.from(CHECKPOINT_DOMAIN + canonicalize(checkpoint), "utf8"));
}

/**
 * A chain sequence number as a checkpoint carries it. The chain counts in `bigint` and the column
 * is `int8`, but a signed JSON document cannot hold one (`canonicalize` refuses a BigInt), so the
 * conversion is explicit and fails closed above 2^53 rather than losing precision silently.
 */
export function checkpointSequenceOf(sequenceNumber: bigint): number | undefined {
  if (sequenceNumber < 1n || sequenceNumber > BigInt(MAX_CHECKPOINT_SEQUENCE)) {
    return undefined;
  }
  return Number(sequenceNumber);
}

// --- Writer -----------------------------------------------------------------------------------

export type CheckpointPolicy = {
  /** Events that must have accrued since the last checkpoint. Integer 1..1000000; default 1000. */
  readonly minEventsBetween: number;
  /** Time that must have passed since it. Integer 1000..86400000; default 60000. */
  readonly minIntervalMs: number;
};

export type CheckpointWriterConfig = {
  readonly db: Database;
  readonly signer: CheckpointSigner;
  /** Used to check the signature of the checkpoint already stored before extending from it. */
  readonly verifier: CheckpointVerifier;
  readonly policy?: Partial<CheckpointPolicy>;
  /** Epoch milliseconds; injected so a writer is reproducible. Default `Date.now`. */
  readonly clock?: () => number;
  /** `lock_timeout` and `statement_timeout` of the write, ms. Integer 1000..60000; default 5000. */
  readonly timeoutMs?: number;
};

/** Why a tick wrote nothing. `empty_chain` and `not_due` are the ordinary cases, not failures. */
export type CheckpointSkipReason =
  | "empty_chain"
  | "not_due"
  /** The chain no longer contains the row this writer last attested: it will not re-anchor it. */
  | "chain_diverged"
  | "signing_failed"
  | "db_unavailable"
  /** No checkpoint among the most recent ones verifies with this key. */
  | "invalid_latest"
  | "invalid_clock"
  | "sequence_overflow";

export type CheckpointTick =
  | { readonly written: true; readonly checkpoint: AuditCheckpoint }
  | { readonly written: false; readonly reason: CheckpointSkipReason };

export type CheckpointWriter = {
  /** One decision. Never throws, never retries: the next tick tries again. */
  tick(): Promise<CheckpointTick>;
  /** Starts the timer. The handle is unref'd, so it never keeps the process alive. */
  start(): void;
  /** Stops the timer and awaits a tick in flight. Idempotent. */
  close(): Promise<void>;
};

const policySchema = z.strictObject({
  minEventsBetween: z.int().min(1).max(1_000_000),
  minIntervalMs: z.int().min(1_000).max(86_400_000),
});

const timeoutSchema = z.int().min(1_000).max(60_000);

/** `clock_timestamp()` in epoch milliseconds, as int8 text (node-postgres returns int8 as text). */
const clockSchema = z.object({ ms: z.string().regex(/^\d{1,15}$/) });

/** The offending policy field. An unknown key is named by zod in `keys`, not in `path`. */
function policyField(issue: z.core.$ZodIssue | undefined): string {
  if (issue === undefined) {
    return "policy";
  }
  if (issue.code === "unrecognized_keys") {
    // The key is the caller's own text, and an error message is a place it must not reach.
    return "[key]";
  }
  return issue.path.length > 0 ? issue.path.map((segment) => String(segment)).join(".") : "policy";
}

/**
 * A verifier that answers with a rejected promise must not take the process down: `=== true`
 * already refuses it, but an unobserved rejection is an `unhandledRejection`, which Node turns
 * into an exit. Observing it keeps the failure closed instead of fatal.
 */
function drainThenable(answer: unknown): void {
  if (typeof answer !== "object" || answer === null) {
    return;
  }
  const then: unknown = Reflect.get(answer, "then");
  if (typeof then === "function") {
    void Promise.resolve(answer).catch(() => undefined);
  }
}

function hasMethod(port: unknown, method: string): boolean {
  if (typeof port !== "object" || port === null) {
    return false;
  }
  return typeof Reflect.get(port, method) === "function";
}

/** The stored row as a signed checkpoint, or `undefined` when it is not one. */
function rowToSignedCheckpoint(row: {
  readonly sequenceNumber: bigint;
  readonly hash: Uint8Array;
  readonly recordedAt: Date;
  readonly signatureKeyId: string;
  readonly signatureValue: Uint8Array;
}): SignedCheckpoint | undefined {
  const sequenceNumber = checkpointSequenceOf(row.sequenceNumber);
  if (sequenceNumber === undefined || row.hash.length !== HASH_LENGTH) {
    return undefined;
  }
  const candidate = {
    checkpoint: {
      version: CHECKPOINT_VERSION,
      sequenceNumber,
      hash: toHex(row.hash),
      recordedAt: row.recordedAt.toISOString(),
    },
    signature: {
      algorithm: "ed25519",
      keyId: row.signatureKeyId,
      value: Buffer.from(row.signatureValue).toString("base64url"),
    },
  };
  const parsed = signedCheckpointSchema.safeParse(candidate);
  return parsed.success ? parsed.data : undefined;
}

/**
 * Checks a stored checkpoint against the operator's key. Only the literal `true` is a verified
 * signature: a verifier backed by a key service may answer with a promise or throw, and neither is
 * an acceptance. A checkpoint that does not verify must not be extended from.
 */
function verifiesWith(signed: SignedCheckpoint, verifier: CheckpointVerifier): boolean {
  const bytes = decodeCheckpointSignature(signed.signature.value);
  if (bytes === undefined) {
    return false;
  }
  let answer: unknown = false;
  try {
    if (signed.signature.keyId === verifier.keyId) {
      answer = verifier.verify(canonicalCheckpointRoot(signed.checkpoint), bytes);
    }
  } catch {
    answer = false;
  }
  drainThenable(answer);
  return answer === true;
}

/**
 * Writes signed checkpoints of the chain head, off the hot path: nothing in `tools/call` waits for
 * one. A checkpoint is due only when **both** conditions hold — enough events and enough time —
 * which bounds the rate at one per `minIntervalMs` under load and writes nothing at all while the
 * system is idle. The cost is that a burst can stay unanchored for up to `minIntervalMs`.
 *
 * Each write is one SERIALIZABLE transaction whose first statement is `LOCK TABLE audit_chain_lock
 * IN EXCLUSIVE MODE`, exactly as the event sink does, so concurrent writers queue instead of
 * racing for the same head. A lost race surfaces as a duplicate key and is simply retried on the
 * next tick.
 *
 * `recordedAt` comes from the injected clock, not from the database, unlike an event's: the writer
 * holds the signing key and is the operator's own process, so it gains nothing by lying about its
 * own timestamp, and an injected clock makes a writer reproducible. The instant is inside the
 * signed material, so it cannot be changed afterwards.
 *
 * Throws `CheckpointError` from the constructor on an unusable config. Nothing else throws: a
 * failing tick returns a reason and the loop lives on, because stopping on a transient signing
 * failure would leave the chain with no anchor at all — worse than the state this step replaces.
 */
export function createCheckpointWriter(config: CheckpointWriterConfig): CheckpointWriter {
  const raw: unknown = config;
  if (typeof raw !== "object" || raw === null) {
    throw new CheckpointError("invalid_argument", "config");
  }
  // Guarded through an `unknown` alias: the declared type makes the check dead to tsc, but the
  // caller may be untyped JavaScript, and a config without a usable client must not build a writer.
  const dbCandidate: unknown = config.db;
  if (
    typeof dbCandidate !== "object" ||
    dbCandidate === null ||
    !hasMethod(dbCandidate, "transaction")
  ) {
    throw new CheckpointError("invalid_argument", "db");
  }
  if (!hasMethod(config.signer, "sign")) {
    throw new CheckpointError("invalid_argument", "signer");
  }
  if (!hasMethod(config.verifier, "verify")) {
    throw new CheckpointError("invalid_argument", "verifier");
  }
  if (config.clock !== undefined && typeof config.clock !== "function") {
    throw new CheckpointError("invalid_argument", "clock");
  }
  const timeout = timeoutSchema.safeParse(config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  if (!timeout.success) {
    throw new CheckpointError("invalid_argument", "timeoutMs");
  }
  const policy = policySchema.safeParse({ ...CHECKPOINT_POLICY_DEFAULTS, ...config.policy });
  if (!policy.success) {
    throw new CheckpointError("invalid_policy", policyField(policy.error.issues[0]));
  }

  const { db, signer, verifier } = config;
  const clock = config.clock ?? Date.now;
  const { minEventsBetween, minIntervalMs } = policy.data;
  // A validated integer only: SET does not accept bind parameters.
  const timeoutLiteral = sql.raw(`'${String(timeout.data)}ms'`);

  let timer: NodeJS.Timeout | undefined;
  let inFlight: Promise<CheckpointTick> | undefined;
  let closed = false;

  const runTick = async (): Promise<CheckpointTick> => {
    let now: unknown;
    try {
      now = clock();
    } catch {
      return { written: false, reason: "invalid_clock" };
    }
    // `Number.isSafeInteger` alone is looser than `Date`: `toISOString` throws past MAX_INSTANT.
    if (typeof now !== "number" || !Number.isSafeInteger(now) || Math.abs(now) > MAX_INSTANT) {
      return { written: false, reason: "invalid_clock" };
    }
    return await db.transaction(
      async (tx): Promise<CheckpointTick> => {
        await tx.execute(sql`SET LOCAL lock_timeout = ${timeoutLiteral}`);
        await tx.execute(sql`SET LOCAL statement_timeout = ${timeoutLiteral}`);
        await tx.execute(sql`LOCK TABLE ${auditChainLock} IN EXCLUSIVE MODE`);
        // The newest checkpoint this key actually signed, not merely the newest row. A row with a
        // garbage signature and a high sequence number — which the append-only rules then make
        // undeletable — would otherwise stop anchoring for good.
        const storedRows = await tx
          .select({
            sequenceNumber: auditCheckpoints.sequenceNumber,
            hash: auditCheckpoints.hash,
            recordedAt: auditCheckpoints.recordedAt,
            signatureKeyId: auditCheckpoints.signatureKeyId,
            signatureValue: auditCheckpoints.signatureValue,
          })
          .from(auditCheckpoints)
          .orderBy(desc(auditCheckpoints.sequenceNumber))
          .limit(MAX_CHECKPOINT_SCAN);
        let latest: SignedCheckpoint | undefined;
        for (const row of storedRows) {
          const signed = rowToSignedCheckpoint(row);
          if (signed !== undefined && verifiesWith(signed, verifier)) {
            latest = signed;
            break;
          }
        }
        if (latest === undefined && storedRows.length > 0) {
          // Never extend from a checkpoint this key did not sign.
          return { written: false, reason: "invalid_latest" };
        }
        const [head] = await tx
          .select({ sequenceNumber: auditEvents.sequenceNumber, hash: auditEvents.hash })
          .from(auditEvents)
          .orderBy(desc(auditEvents.sequenceNumber))
          .limit(1);
        if (head === undefined) {
          return { written: false, reason: "empty_chain" };
        }
        const sequenceNumber = checkpointSequenceOf(head.sequenceNumber);
        if (sequenceNumber === undefined || head.hash.length !== HASH_LENGTH) {
          return { written: false, reason: "sequence_overflow" };
        }
        const since = latest === undefined ? 0 : latest.checkpoint.sequenceNumber;
        const sinceTime =
          latest === undefined ? undefined : new Date(latest.checkpoint.recordedAt).getTime();
        if (latest !== undefined) {
          // **The writer does not launder a rebuilt chain.** Signing whatever head the database
          // shows would hand an attacker who can write to `audit_events` a genuine signature over a
          // chain they fabricated: delete the rows, rebuild `minEventsBetween` of them, wait a tick.
          // So the row this writer last attested must still be there, carrying the hash it signed.
          const [pinned] = await tx
            .select({ hash: auditEvents.hash })
            .from(auditEvents)
            .where(eq(auditEvents.sequenceNumber, BigInt(latest.checkpoint.sequenceNumber)));
          if (pinned === undefined || toHex(pinned.hash) !== latest.checkpoint.hash) {
            return { written: false, reason: "chain_diverged" };
          }
          // A chain shorter than what was already attested is divergence, not "nothing new yet".
          if (sequenceNumber < since) {
            return { written: false, reason: "chain_diverged" };
          }
          // A checkpoint dated after `now` would wedge the interval test until real time caught up.
          if (sinceTime !== undefined && now < sinceTime) {
            return { written: false, reason: "invalid_clock" };
          }
        }
        // Both conditions, not either: see the note above.
        if (
          sequenceNumber - since < minEventsBetween ||
          (sinceTime !== undefined && now - sinceTime < minIntervalMs)
        ) {
          return { written: false, reason: "not_due" };
        }
        const dbClock = await tx.execute(
          sql`SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint::text AS ms`,
        );
        // Read so that a write is never attempted against an unreachable server; the signed
        // instant stays the injected one.
        clockSchema.parse(dbClock.rows[0]);
        const checkpoint: AuditCheckpoint = {
          version: CHECKPOINT_VERSION,
          sequenceNumber,
          hash: toHex(head.hash),
          recordedAt: new Date(now).toISOString(),
        };
        if (!isCanonicalCheckpoint(checkpoint)) {
          return { written: false, reason: "signing_failed" };
        }
        let keyId: unknown;
        let signature: unknown;
        try {
          keyId = signer.keyId;
          if (typeof keyId !== "string" || !KEY_ID.test(keyId)) {
            return { written: false, reason: "signing_failed" };
          }
          signature = signer.sign(canonicalCheckpointRoot(checkpoint));
        } catch {
          return { written: false, reason: "signing_failed" };
        }
        if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LENGTH) {
          return { written: false, reason: "signing_failed" };
        }
        // Store nothing this key cannot verify: a signer paired with the wrong verifier would
        // otherwise write one checkpoint and then stall on it for ever, undeletable.
        const candidate: SignedCheckpoint = {
          checkpoint,
          signature: {
            algorithm: "ed25519",
            keyId,
            value: Buffer.from(signature).toString("base64url"),
          },
        };
        if (!verifiesWith(candidate, verifier)) {
          return { written: false, reason: "signing_failed" };
        }
        await tx.insert(auditCheckpoints).values({
          sequenceNumber: head.sequenceNumber,
          hash: head.hash,
          recordedAt: new Date(now),
          signatureKeyId: keyId,
          signatureValue: signature,
        });
        return { written: true, checkpoint: Object.freeze(checkpoint) };
      },
      { isolationLevel: "serializable" },
    );
  };

  const tick = async (): Promise<CheckpointTick> => {
    if (closed) {
      return { written: false, reason: "db_unavailable" };
    }
    if (inFlight !== undefined) {
      return await inFlight;
    }
    const pending = runTick().catch((): CheckpointTick => ({
      written: false,
      reason: "db_unavailable",
    }));
    inFlight = pending;
    try {
      return await pending;
    } finally {
      inFlight = undefined;
    }
  };

  return {
    tick,
    start: () => {
      if (closed || timer !== undefined) {
        return;
      }
      timer = setInterval(
        () => {
          void tick();
        },
        Math.min(Math.floor(minIntervalMs / 4), MAX_TICK_INTERVAL_MS),
      );
      // The writer must never be the reason a process stays alive.
      timer.unref();
    },
    close: async () => {
      closed = true;
      if (timer !== undefined) {
        clearInterval(timer);
        timer = undefined;
      }
      await inFlight;
    },
  };
}

// --- Reading the latest checkpoint --------------------------------------------------------------

/**
 * The newest checkpoint this key actually signed, for a caller that needs to carry one somewhere
 * else — an Evidence Passport nests it so a regulator receives the chain's anchor in the same
 * file as the policy it anchors.
 *
 * It lives here, next to the writer, because the table, the `bigint` and `Buffer` conversions and
 * the fail-closed rule on sequence numbers past 2^53 are this module's, and a second copy of them
 * in a consumer would be a second place to get them wrong. The scan is bounded exactly as the
 * writer's is: one row with a garbage signature must not hide every good checkpoint beneath it.
 *
 * Returns `undefined` when there is no checkpoint this key signed, or when the database cannot be
 * read — a caller that needs a checkpoint fails closed by not having one, rather than by throwing.
 */
export async function readLatestSignedCheckpoint(
  db: Database,
  deps: { readonly verifier: CheckpointVerifier; readonly timeoutMs?: number },
): Promise<SignedCheckpoint | undefined> {
  const timeout = timeoutSchema.safeParse(deps.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  if (!timeout.success) {
    return undefined;
  }
  const timeoutLiteral = sql.raw(`'${String(timeout.data)}ms'`);
  try {
    return await db.transaction(
      async (tx): Promise<SignedCheckpoint | undefined> => {
        await tx.execute(sql`SET LOCAL statement_timeout = ${timeoutLiteral}`);
        const rows = await tx
          .select({
            sequenceNumber: auditCheckpoints.sequenceNumber,
            hash: auditCheckpoints.hash,
            recordedAt: auditCheckpoints.recordedAt,
            signatureKeyId: auditCheckpoints.signatureKeyId,
            signatureValue: auditCheckpoints.signatureValue,
          })
          .from(auditCheckpoints)
          .orderBy(desc(auditCheckpoints.sequenceNumber))
          .limit(MAX_CHECKPOINT_SCAN);
        for (const row of rows) {
          const signed = rowToSignedCheckpoint(row);
          if (signed !== undefined && verifiesWith(signed, deps.verifier)) {
            return signed;
          }
        }
        return undefined;
      },
      { accessMode: "read only", isolationLevel: "repeatable read" },
    );
  } catch {
    return undefined;
  }
}
