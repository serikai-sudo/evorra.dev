import { prepareEvent, storedPayload } from "./event";
import { computeEventHash, genesisHash } from "./hash";
import type { AuditEvent, AuditRecord } from "./types";
import type { ChainRow } from "./verify";

/**
 * Test-only fixtures: deterministic audit events and the chain rows a correct writer would
 * store for them. Not exported from the package.
 */

const BASE_TIME = Date.UTC(2026, 10, 25, 10, 0, 0, 0);

export function requestIdOf(index: number): string {
  return `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
}

/** Cycles through the four event kinds; time advances 1 ms per event. */
export function sampleEvent(index: number): AuditEvent {
  const common = {
    requestId: requestIdOf(Math.floor(index / 2)),
    toolName: index % 3 === 0 ? "transfer-funds" : "credit-dossier-read",
    timestamp: new Date(BASE_TIME + index),
  };
  switch (index % 4) {
    case 0:
      return {
        kind: "authorize",
        ...common,
        decision: "allow",
        reasons: ["permit-0001"],
        agentId: "credit-bot",
        onBehalfOf: "aigerim",
        argumentsDigest: "a".repeat(64),
      };
    case 1:
      return { kind: "upstream_ok", ...common };
    case 2:
      return { kind: "upstream_error", ...common, code: "upstream_timeout" };
    default:
      return { kind: "deny_response", ...common };
  }
}

export function sampleEvents(count: number, offset = 0): AuditEvent[] {
  return Array.from({ length: count }, (_, index) => sampleEvent(offset + index));
}

/** The writer's clock in fixtures: 5 ms after the event. */
export function recordedAtOf(event: AuditRecord): Date {
  return new Date(event.timestamp.getTime() + 5);
}

/**
 * Rows exactly as `createPostgresAuditSink` would write them, starting after `previous`. Takes
 * `AuditRecord`, not `AuditEvent`: one chain carries an agent's calls and an operator's actions
 * together, so a fixture of that chain has to be able to hold both.
 */
export function buildChain(
  events: readonly AuditRecord[],
  previous: { readonly sequenceNumber: bigint; readonly hash: Uint8Array } = {
    sequenceNumber: 0n,
    hash: genesisHash(),
  },
): ChainRow[] {
  const rows: ChainRow[] = [];
  let prevHash = previous.hash;
  let sequenceNumber = previous.sequenceNumber;
  for (const event of events) {
    const prepared = prepareEvent(event);
    const recordedAt = recordedAtOf(event);
    const stored = storedPayload(prepared, recordedAt);
    const hash = computeEventHash(prevHash, stored.payload);
    sequenceNumber += 1n;
    rows.push({
      sequenceNumber,
      requestId: prepared.columns.requestId,
      eventType: prepared.columns.eventType,
      toolName: prepared.columns.toolName,
      occurredAt: prepared.columns.occurredAt,
      recordedAt,
      payload: JSON.parse(stored.canonical) as unknown,
      prevHash,
      hash,
    });
    prevHash = hash;
  }
  return rows;
}
