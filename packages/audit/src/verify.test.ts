import { describe, expect, it } from "vitest";

import { computeEventHash, genesisHash, toHex } from "./hash";
import { buildChain, sampleEvents } from "./test-chain";
import { checkChainSegment, type ChainRow } from "./verify";

const START = { nextSequence: 1n, prevHash: genesisHash() };

function at(rows: readonly ChainRow[], index: number): ChainRow {
  const row = rows[index];
  if (row === undefined) {
    throw new Error(`no row ${String(index)}`);
  }
  return row;
}

function replace(rows: readonly ChainRow[], index: number, patch: Partial<ChainRow>): ChainRow[] {
  return rows.map((row, position) => (position === index ? { ...row, ...patch } : row));
}

describe("checkChainSegment (pure)", () => {
  it("accepts a correct chain and returns the next anchor", () => {
    const rows = buildChain(sampleEvents(5));
    const result = checkChainSegment(rows, START);
    expect(result).toEqual({
      checked: 5,
      anchor: {
        nextSequence: 6n,
        prevHash: at(rows, 4).hash,
        lastOccurredAt: at(rows, 4).occurredAt,
      },
    });
  });

  it("continues across segments from the returned anchor", () => {
    const rows = buildChain(sampleEvents(8));
    const first = checkChainSegment(rows.slice(0, 3), START);
    const second = checkChainSegment(rows.slice(3), first.anchor);
    expect(first.checked + second.checked).toBe(8);
    expect(second.hardBreak).toBeUndefined();
  });

  it("gap: a missing row", () => {
    const rows = buildChain(sampleEvents(5));
    const result = checkChainSegment([...rows.slice(0, 2), ...rows.slice(3)], START);
    expect(result.hardBreak).toEqual({
      sequenceNumber: 4n,
      reason: "gap",
      expected: "3",
      actual: "4",
    });
    expect(result.checked).toBe(2);
  });

  it("gap: a chain that does not start at 1", () => {
    const rows = buildChain(sampleEvents(3));
    expect(checkChainSegment(rows.slice(1), START).hardBreak).toMatchObject({
      sequenceNumber: 2n,
      reason: "gap",
    });
  });

  it("wrong_prev_hash: a row that links to something else", () => {
    const rows = buildChain(sampleEvents(4));
    const forged = genesisHash();
    const result = checkChainSegment(replace(rows, 2, { prevHash: forged }), START);
    expect(result.hardBreak).toEqual({
      sequenceNumber: 3n,
      reason: "wrong_prev_hash",
      expected: toHex(at(rows, 1).hash),
      actual: toHex(forged),
    });
  });

  it("wrong_hash: a rewritten payload", () => {
    const rows = buildChain(sampleEvents(4));
    const row = at(rows, 1);
    const payload = { ...(row.payload as Record<string, unknown>), toolName: "transfer-funds" };
    const result = checkChainSegment(replace(rows, 1, { payload }), START);
    expect(result.hardBreak).toEqual({
      sequenceNumber: 2n,
      reason: "wrong_hash",
      expected: toHex(computeEventHash(row.prevHash, payload)),
      actual: toHex(row.hash),
    });
  });

  it("wrong_hash: a rewritten hash", () => {
    const rows = buildChain(sampleEvents(4));
    const result = checkChainSegment(replace(rows, 2, { hash: new Uint8Array([0]) }), START);
    expect(result.hardBreak).toMatchObject({
      sequenceNumber: 3n,
      reason: "wrong_hash",
      actual: "00",
    });
  });

  it("wrong_hash: a payload that cannot be canonicalized", () => {
    const rows = buildChain(sampleEvents(2));
    const result = checkChainSegment(replace(rows, 1, { payload: { n: Number.NaN } }), START);
    expect(result.hardBreak).toEqual({
      sequenceNumber: 2n,
      reason: "wrong_hash",
      actual: toHex(at(rows, 1).hash),
    });
  });

  it("wrong_hash: a stored payload that could not be read (oversized or not JSON)", () => {
    const rows = buildChain(sampleEvents(2));
    expect(checkChainSegment(replace(rows, 0, { payload: undefined }), START).hardBreak).toEqual({
      sequenceNumber: 1n,
      reason: "wrong_hash",
      actual: toHex(at(rows, 0).hash),
    });
  });

  it.each([
    ["tool_name", { toolName: "transfer-funds-2" }],
    ["event_type", { eventType: "upstream_ok" }],
    ["request_id", { requestId: "forged" }],
    ["occurred_at", { occurredAt: new Date(0) }],
    ["recorded_at", { recordedAt: new Date(0) }],
  ])("column_mismatch: %s differs from the hashed payload", (_column, patch) => {
    const rows = buildChain(sampleEvents(3));
    const result = checkChainSegment(replace(rows, 0, patch), START);
    expect(result.hardBreak).toEqual({ sequenceNumber: 1n, reason: "column_mismatch" });
  });

  it("non_monotonic_time is soft: reported once, checking goes on", () => {
    const events = sampleEvents(6);
    const shifted = events.map((event, index) =>
      index === 3 || index === 5
        ? { ...event, timestamp: new Date(event.timestamp.getTime() - 10) }
        : event,
    );
    const rows = buildChain(shifted);
    const result = checkChainSegment(rows, START);
    expect(result.hardBreak).toBeUndefined();
    expect(result.checked).toBe(6);
    expect(result.timeAnomaly).toEqual({
      sequenceNumber: 4n,
      reason: "non_monotonic_time",
      expected: at(rows, 2).occurredAt.toISOString(),
      actual: at(rows, 3).occurredAt.toISOString(),
    });
  });
});
