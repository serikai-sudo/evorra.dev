import { auditEvents } from "@mcpshield/db";
import { and, asc, eq, gte, lte, sql } from "drizzle-orm";
import { z } from "zod";

import {
  canonicalCheckpointRoot,
  decodeCheckpointSignature,
  signedCheckpointSchema,
  type CheckpointVerifier,
  type SignedCheckpoint,
} from "./checkpoints";
import { AuditError } from "./errors";
import { MAX_PAYLOAD_BYTES } from "./event";
import { computeEventHash, equalBytes, genesisHash, toHex } from "./hash";
import type { VerifyBreak, VerifyConfig, VerifyReport } from "./types";

/** One stored record, as read back from the database (which is not trusted). */
export type ChainRow = {
  readonly sequenceNumber: bigint;
  readonly requestId: string;
  readonly eventType: string;
  /** NULL for an operator action, which names no tool (migration 0004). */
  readonly toolName: string | null;
  readonly occurredAt: Date;
  readonly recordedAt: Date;
  /** The parsed payload; `undefined` when the stored text is too large or not JSON. */
  readonly payload: unknown;
  readonly prevHash: Uint8Array;
  readonly hash: Uint8Array;
};

/** What the next row must link to. */
export type ChainAnchor = {
  readonly nextSequence: bigint;
  readonly prevHash: Uint8Array;
  readonly lastOccurredAt?: Date;
};

export type SegmentResult = {
  readonly checked: number;
  readonly hardBreak?: VerifyBreak;
  readonly timeAnomaly?: VerifyBreak;
  readonly anchor: ChainAnchor;
};

const payloadColumnsSchema = z.object({
  kind: z.string(),
  requestId: z.string(),
  /** Absent for an operator action; the column must then be NULL. */
  toolName: z.string().optional(),
  timestamp: z.string(),
  recordedAt: z.string(),
});

/** The payload carries the same instant as the column, in canonical ISO 8601 form. */
function sameInstant(iso: string, column: Date): boolean {
  const time = Date.parse(iso);
  return !Number.isNaN(time) && new Date(time).toISOString() === iso && time === column.getTime();
}

function columnsMatch(row: ChainRow): boolean {
  const parsed = payloadColumnsSchema.safeParse(row.payload);
  if (!parsed.success) {
    return false;
  }
  const { kind, requestId, toolName, timestamp, recordedAt } = parsed.data;
  return (
    kind === row.eventType &&
    requestId === row.requestId &&
    // An event without a tool in its payload must have NULL in the column, and the other way
    // round: a column filled in for an operator action is a mismatch, not a detail.
    (toolName ?? null) === row.toolName &&
    sameInstant(timestamp, row.occurredAt) &&
    sameInstant(recordedAt, row.recordedAt)
  );
}

function recomputedHash(row: ChainRow): Uint8Array | undefined {
  try {
    return computeEventHash(row.prevHash, row.payload);
  } catch {
    return undefined;
  }
}

/**
 * Pure check of consecutive rows against an anchor. Per row, in order: `gap`, `wrong_prev_hash`,
 * `wrong_hash` (SHA-256 recomputed from `prev_hash` and the canonical payload), `column_mismatch`
 * (indexed columns and `recorded_at` vs payload). The first of these stops the segment.
 * `non_monotonic_time` (of `occurred_at`) is soft: only the first is reported, checking goes on.
 */
export function checkChainSegment(rows: readonly ChainRow[], start: ChainAnchor): SegmentResult {
  let anchor = start;
  let checked = 0;
  let timeAnomaly: VerifyBreak | undefined;
  const result = (hardBreak?: VerifyBreak): SegmentResult => ({
    checked,
    anchor,
    ...(hardBreak === undefined ? {} : { hardBreak }),
    ...(timeAnomaly === undefined ? {} : { timeAnomaly }),
  });

  for (const row of rows) {
    const { sequenceNumber } = row;
    if (sequenceNumber !== anchor.nextSequence) {
      return result({
        sequenceNumber,
        reason: "gap",
        expected: String(anchor.nextSequence),
        actual: String(sequenceNumber),
      });
    }
    if (!equalBytes(row.prevHash, anchor.prevHash)) {
      return result({
        sequenceNumber,
        reason: "wrong_prev_hash",
        expected: toHex(anchor.prevHash),
        actual: toHex(row.prevHash),
      });
    }
    const expected = recomputedHash(row);
    if (expected === undefined || !equalBytes(expected, row.hash)) {
      return result({
        sequenceNumber,
        reason: "wrong_hash",
        ...(expected === undefined ? {} : { expected: toHex(expected) }),
        actual: toHex(row.hash),
      });
    }
    if (!columnsMatch(row)) {
      return result({ sequenceNumber, reason: "column_mismatch" });
    }
    const previousTime = anchor.lastOccurredAt;
    if (
      timeAnomaly === undefined &&
      previousTime !== undefined &&
      row.occurredAt.getTime() < previousTime.getTime()
    ) {
      timeAnomaly = {
        sequenceNumber,
        reason: "non_monotonic_time",
        expected: previousTime.toISOString(),
        actual: row.occurredAt.toISOString(),
      };
    }
    checked += 1;
    anchor = {
      nextSequence: sequenceNumber + 1n,
      prevHash: row.hash,
      lastOccurredAt: row.occurredAt,
    };
  }
  return result();
}

const MAX_CHECKPOINTS = 4_096;

const configSchema = z.object({
  fromSequence: z.bigint().min(1n),
  toSequence: z.bigint().min(1n).optional(),
  batchSize: z.int().min(1).max(10_000),
  timeoutMs: z.int().min(1_000).max(300_000),
  expectedHead: z
    .strictObject({
      sequenceNumber: z.bigint().min(1n),
      hash: z.string().regex(/^[0-9a-f]{64}$/),
    })
    .optional(),
  expectedCheckpoints: z.array(z.unknown()).max(MAX_CHECKPOINTS).optional(),
});

/** See `checkpoints.ts`: an unobserved rejected promise would exit the process, not fail closed. */
function drainThenable(answer: unknown): void {
  if (typeof answer !== "object" || answer === null) {
    return;
  }
  const then: unknown = Reflect.get(answer, "then");
  if (typeof then === "function") {
    void Promise.resolve(answer).catch(() => undefined);
  }
}

/**
 * Each supplied checkpoint, shape-checked and signature-checked, or the first one that is not.
 * A checkpoint that fails either is never used as an anchor: an unverifiable anchor is no anchor.
 * Only the literal `true` counts as a verified signature — a verifier backed by a key service may
 * answer with a promise or throw, and neither is an acceptance.
 */
function checkCheckpoints(
  supplied: readonly unknown[],
  verifier: CheckpointVerifier,
): { readonly anchors: readonly SignedCheckpoint[] } | { readonly broken: VerifyBreak } {
  const anchors: SignedCheckpoint[] = [];
  for (const [index, candidate] of supplied.entries()) {
    const parsed = signedCheckpointSchema.safeParse(candidate);
    const bytes = parsed.success
      ? decodeCheckpointSignature(parsed.data.signature.value)
      : undefined;
    let answer: unknown = false;
    if (parsed.success && bytes !== undefined) {
      try {
        if (parsed.data.signature.keyId === verifier.keyId) {
          answer = verifier.verify(canonicalCheckpointRoot(parsed.data.checkpoint), bytes);
        }
      } catch {
        answer = false;
      }
    }
    drainThenable(answer);
    if (!parsed.success || answer !== true) {
      return {
        broken: {
          sequenceNumber: parsed.success ? BigInt(parsed.data.checkpoint.sequenceNumber) : 0n,
          reason: "checkpoint_bad_signature",
          checkpointIndex: index,
        },
      };
    }
    anchors.push(parsed.data);
  }
  return { anchors };
}

/** Parsed once from the stored text: drizzle's jsonb mapping would re-parse a jsonb string. */
function hasVerifier(port: unknown): port is CheckpointVerifier {
  return (
    typeof port === "object" && port !== null && typeof Reflect.get(port, "verify") === "function"
  );
}

function parsePayload(text: string | null): unknown {
  if (text === null) {
    return undefined;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

const ROW_COLUMNS = {
  sequenceNumber: auditEvents.sequenceNumber,
  requestId: auditEvents.requestId,
  eventType: auditEvents.eventType,
  toolName: auditEvents.toolName,
  occurredAt: auditEvents.occurredAt,
  recordedAt: auditEvents.recordedAt,
  // Oversized payloads are not even transferred; they fail as wrong_hash.
  payloadText: sql<
    string | null
  >`CASE WHEN octet_length(${auditEvents.payload}::text) <= ${MAX_PAYLOAD_BYTES} THEN ${auditEvents.payload}::text END`,
  prevHash: auditEvents.prevHash,
  hash: auditEvents.hash,
};

/**
 * Recomputes the hash chain over `[fromSequence, toSequence]` from one consistent snapshot
 * (REPEATABLE READ, READ ONLY), reading `batchSize` rows at a time. The database is not trusted:
 * every hash is recomputed in the application. With `expectedHead` (kept outside the database)
 * a truncated tail, an emptied table or a recomputed chain is reported as `anchor_mismatch`.
 * Throws `AuditError` (`invalid_argument`, `db_unavailable`) instead of reporting a chain it
 * could not read.
 */
export async function verifyAuditChain(config: VerifyConfig): Promise<VerifyReport> {
  const parsed = configSchema.safeParse({
    fromSequence: config.fromSequence ?? 1n,
    toSequence: config.toSequence,
    batchSize: config.batchSize ?? 1_000,
    timeoutMs: config.timeoutMs ?? 30_000,
    expectedHead: config.expectedHead,
    expectedCheckpoints: config.expectedCheckpoints,
  });
  if (!parsed.success) {
    throw new AuditError("invalid_argument");
  }
  const { fromSequence, toSequence, batchSize, timeoutMs, expectedHead } = parsed.data;
  const supplied = parsed.data.expectedCheckpoints ?? [];
  // Checkpoints are signed, so a caller who supplies them must supply the key as well. A missing
  // port is the caller's mistake, not a finding about the chain.
  if (supplied.length > 0 && !hasVerifier(config.checkpointVerifier)) {
    throw new AuditError("invalid_argument");
  }
  let checked0:
    { readonly anchors: readonly SignedCheckpoint[] } | { readonly broken: VerifyBreak };
  try {
    checked0 = hasVerifier(config.checkpointVerifier)
      ? checkCheckpoints(supplied, config.checkpointVerifier)
      : { anchors: [] as readonly SignedCheckpoint[] };
  } catch {
    // A hostile element (a throwing getter or proxy trap) is not a usable anchor, and the package
    // contract is that only `AuditError` leaves here.
    checked0 = {
      broken: { sequenceNumber: 0n, reason: "checkpoint_bad_signature", checkpointIndex: 0 },
    };
  }
  // An unverifiable anchor stops the run before the database is touched: nothing can be said about
  // anchoring, and `valid` must not read `true` on the strength of a broken checkpoint.
  if ("broken" in checked0) {
    return { valid: false, anchored: false, checked: 0, firstBreakAt: checked0.broken };
  }
  // A checkpoint outside the range being verified can never be matched against a row, so it must
  // not anchor the run and must not be reported as a missing one either. `expectedHead` is range-
  // checked above by rejecting the call; a whole array is filtered instead.
  const anchors = checked0.anchors.filter(
    (anchor) =>
      BigInt(anchor.checkpoint.sequenceNumber) >= fromSequence &&
      (toSequence === undefined || BigInt(anchor.checkpoint.sequenceNumber) <= toSequence),
  );
  const anchored = anchors.length > 0 || expectedHead !== undefined;
  if (
    (toSequence !== undefined && toSequence < fromSequence) ||
    (expectedHead !== undefined &&
      (expectedHead.sequenceNumber < fromSequence ||
        (toSequence !== undefined && expectedHead.sequenceNumber > toSequence)))
  ) {
    throw new AuditError("invalid_argument");
  }

  try {
    return await config.db.transaction(
      async (tx): Promise<VerifyReport> => {
        await tx.execute(sql`SET LOCAL statement_timeout = ${sql.raw(`'${String(timeoutMs)}ms'`)}`);

        let anchor: ChainAnchor;
        if (fromSequence === 1n) {
          anchor = { nextSequence: 1n, prevHash: genesisHash() };
        } else {
          const [previous] = await tx
            .select({ hash: auditEvents.hash, occurredAt: auditEvents.occurredAt })
            .from(auditEvents)
            .where(eq(auditEvents.sequenceNumber, fromSequence - 1n));
          if (previous === undefined) {
            return {
              valid: false,
              anchored,
              checked: 0,
              firstBreakAt: {
                sequenceNumber: fromSequence - 1n,
                reason: "gap",
                expected: String(fromSequence - 1n),
              },
            };
          }
          anchor = {
            nextSequence: fromSequence,
            prevHash: previous.hash,
            lastOccurredAt: previous.occurredAt,
          };
        }

        let checked = 0;
        let cursor = fromSequence;
        let timeAnomaly: VerifyBreak | undefined;
        let head: VerifyReport["head"];
        let anchorSeen = false;
        const seen = new Set<number>();
        const report = (firstBreakAt?: VerifyBreak): VerifyReport => ({
          valid: firstBreakAt === undefined,
          anchored,
          checked,
          ...(firstBreakAt === undefined ? {} : { firstBreakAt }),
          ...(timeAnomaly === undefined ? {} : { firstTimeAnomalyAt: timeAnomaly }),
          ...(head === undefined ? {} : { head }),
        });

        for (;;) {
          const stored = await tx
            .select(ROW_COLUMNS)
            .from(auditEvents)
            .where(
              and(
                gte(auditEvents.sequenceNumber, cursor),
                toSequence === undefined ? undefined : lte(auditEvents.sequenceNumber, toSequence),
              ),
            )
            .orderBy(asc(auditEvents.sequenceNumber))
            .limit(batchSize);
          const rows: ChainRow[] = stored.map(({ payloadText, ...row }) => ({
            ...row,
            payload: parsePayload(payloadText),
          }));
          const segment = checkChainSegment(rows, anchor);
          checked += segment.checked;
          timeAnomaly ??= segment.timeAnomaly;
          if (segment.checked > 0) {
            head = {
              sequenceNumber: segment.anchor.nextSequence - 1n,
              hash: toHex(segment.anchor.prevHash),
            };
          }
          // Checkpoints first: a signed anchor outranks the unsigned `expectedHead`. Only rows
          // that passed every hard check can confirm one, as for `expectedHead` below.
          const verified = rows.slice(0, segment.checked);
          for (const [index, pin] of anchors.entries()) {
            const { sequenceNumber, hash } = pin.checkpoint;
            const pinnedRow = verified.find((row) => row.sequenceNumber === BigInt(sequenceNumber));
            if (pinnedRow === undefined) {
              continue;
            }
            seen.add(index);
            if (toHex(pinnedRow.hash) !== hash) {
              return report({
                sequenceNumber: BigInt(sequenceNumber),
                reason: "checkpoint_mismatch",
                checkpointIndex: index,
              });
            }
          }
          if (expectedHead !== undefined) {
            const pinned = rows
              .slice(0, segment.checked)
              .find((row) => row.sequenceNumber === expectedHead.sequenceNumber);
            if (pinned !== undefined) {
              anchorSeen = true;
              if (toHex(pinned.hash) !== expectedHead.hash) {
                return report({
                  sequenceNumber: expectedHead.sequenceNumber,
                  reason: "anchor_mismatch",
                  expected: expectedHead.hash,
                  actual: toHex(pinned.hash),
                });
              }
            }
          }
          if (segment.hardBreak !== undefined) {
            return report(segment.hardBreak);
          }
          anchor = segment.anchor;
          const last = rows.at(-1);
          if (last === undefined || rows.length < batchSize) {
            break;
          }
          cursor = last.sequenceNumber + 1n;
        }
        // A checkpoint whose row never appeared: the tail was cut, the table emptied, or the
        // chain rebuilt from a different point. The signature proves the row once existed.
        const missing = anchors.findIndex((_, index) => !seen.has(index));
        if (missing >= 0) {
          const pin = anchors[missing];
          if (pin !== undefined) {
            return report({
              sequenceNumber: BigInt(pin.checkpoint.sequenceNumber),
              reason: "checkpoint_truncated",
              checkpointIndex: missing,
            });
          }
        }
        if (expectedHead !== undefined && !anchorSeen) {
          return report({
            sequenceNumber: expectedHead.sequenceNumber,
            reason: "anchor_mismatch",
            expected: expectedHead.hash,
          });
        }
        return report();
      },
      { isolationLevel: "repeatable read", accessMode: "read only" },
    );
  } catch (error) {
    throw error instanceof AuditError ? error : new AuditError("db_unavailable");
  }
}
