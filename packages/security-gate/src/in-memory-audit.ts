import {
  checkChainSegment,
  computeEventHash,
  genesisHash,
  prepareEvent,
  storedPayload,
  type ChainRow,
  type SegmentResult,
} from "@mcpshield/audit";
import type { AuditEvent, AuditSink } from "@mcpshield/server-factory";

/**
 * In-memory audit sink for the gate. Rows are built exactly as the Postgres sink builds them
 * (`prepareEvent` -> `storedPayload` -> `computeEventHash`), so an event the real sink would
 * reject is rejected here too, and the chain is verified with the real `checkChainSegment`.
 * `recordedAt` comes from a logical clock: no wall time enters the trail.
 */

/** Logical clock origin; each row is 1 ms later than the previous one. */
const CLOCK_ORIGIN = Date.UTC(2026, 0, 1);

export type InMemoryAuditSink = AuditSink & {
  /** Synchronous append; returns the sequence number. Throws `AuditError` on invalid events. */
  append(event: AuditEvent): bigint;
  rows(): readonly ChainRow[];
  verify(): SegmentResult;
};

export function createInMemoryAuditSink(): InMemoryAuditSink {
  const rows: ChainRow[] = [];

  const append = (event: AuditEvent): bigint => {
    const prepared = prepareEvent(event);
    const previous = rows.at(-1);
    const sequenceNumber = (previous?.sequenceNumber ?? 0n) + 1n;
    const recordedAt = new Date(CLOCK_ORIGIN + Number(sequenceNumber));
    const stored = storedPayload(prepared, recordedAt);
    const prevHash = previous?.hash ?? genesisHash();
    rows.push(
      Object.freeze({
        sequenceNumber,
        requestId: prepared.columns.requestId,
        eventType: prepared.columns.eventType,
        toolName: prepared.columns.toolName,
        occurredAt: prepared.columns.occurredAt,
        recordedAt,
        payload: JSON.parse(stored.canonical) as unknown,
        prevHash,
        hash: computeEventHash(prevHash, stored.payload),
      }),
    );
    return sequenceNumber;
  };

  return {
    append,
    record: (event) => {
      try {
        append(event);
        return Promise.resolve();
      } catch (error) {
        return Promise.reject(error instanceof Error ? error : new Error("audit_rejected"));
      }
    },
    rows: () => [...rows],
    verify: () => checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() }),
  };
}
