import { auditEvents } from "@mcpshield/db";
import { asc } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import { computeEventHash, toHex } from "./hash";
import { createPostgresAuditSink } from "./postgres-sink";
import { buildChain, sampleEvent, sampleEvents } from "./test-chain";
import { createTestDatabase, type TestDatabase } from "./test-database";
import type { AuditEvent } from "./types";
import { verifyAuditChain, type ChainRow } from "./verify";

/** Requires a live Postgres (pnpm db:up && pnpm db:migrate); not part of the main gate. */

const databases: TestDatabase[] = [];

afterEach(async () => {
  await Promise.all(databases.splice(0).map((database) => database.dispose()));
});

async function withEvents(label: string, events: readonly AuditEvent[]): Promise<TestDatabase> {
  const database = await createTestDatabase(label);
  databases.push(database);
  const sink = createPostgresAuditSink({ db: database.db });
  for (const event of events) {
    await sink.record(event);
  }
  return database;
}

/** Hashes as stored (the writer's clock is part of each payload, so fixtures cannot predict them). */
async function storedHashes(database: TestDatabase): Promise<string[]> {
  const rows = await database.db
    .select({ hash: auditEvents.hash })
    .from(auditEvents)
    .orderBy(asc(auditEvents.sequenceNumber));
  return rows.map((row) => toHex(row.hash));
}

/** Inserts a precomputed valid chain directly (fast path for large volumes). */
async function insertChain(database: TestDatabase, rows: readonly ChainRow[]): Promise<void> {
  for (let start = 0; start < rows.length; start += 1_000) {
    await database.db.insert(auditEvents).values(
      rows.slice(start, start + 1_000).map((row) => ({
        sequenceNumber: row.sequenceNumber,
        requestId: row.requestId,
        eventType: row.eventType,
        toolName: row.toolName,
        occurredAt: row.occurredAt,
        recordedAt: row.recordedAt,
        payload: row.payload,
        prevHash: row.prevHash,
        hash: row.hash,
      })),
    );
  }
}

/** Tampering bypasses the append-only rule exactly as an owner or superuser could. */
async function tamper(database: TestDatabase, rule: string, statement: string): Promise<void> {
  await database.run(`ALTER TABLE audit_events DISABLE RULE ${rule}`);
  try {
    const result = await database.run(statement);
    expect(result.rowCount).toBe(1);
  } finally {
    await database.run(`ALTER TABLE audit_events ENABLE RULE ${rule}`);
  }
}

describe("verifyAuditChain", () => {
  it("100 events: valid, head is the last row", async () => {
    const events = sampleEvents(100);
    const database = await withEvents("valid", events);
    const hashes = await storedHashes(database);
    expect(await verifyAuditChain({ db: database.db, batchSize: 7 })).toEqual({
      valid: true,
      anchored: false,
      checked: 100,
      head: { sequenceNumber: 100n, hash: hashes[99] },
    });
  });

  it("a too-short forged hash is refused by the CHECK constraint even without the rule", async () => {
    const database = await withEvents("short_hash", sampleEvents(3));
    await database.run("ALTER TABLE audit_events DISABLE RULE audit_events_no_update");
    await expect(
      database.run("UPDATE audit_events SET hash = '\\x00'::bytea WHERE sequence_number = 2"),
    ).rejects.toThrow();
    await database.run("ALTER TABLE audit_events ENABLE RULE audit_events_no_update");
    expect((await verifyAuditChain({ db: database.db })).valid).toBe(true);
  });

  it("a rewritten hash (rule audit_events_no_update disabled): wrong_hash", async () => {
    const events = sampleEvents(100);
    const database = await withEvents("tamper_hash", events);
    const hashes = await storedHashes(database);
    await tamper(
      database,
      "audit_events_no_update",
      "UPDATE audit_events SET hash = decode(repeat('ab', 32), 'hex') WHERE sequence_number = 50",
    );
    expect(await verifyAuditChain({ db: database.db, batchSize: 30 })).toEqual({
      valid: false,
      anchored: false,
      checked: 49,
      firstBreakAt: {
        sequenceNumber: 50n,
        reason: "wrong_hash",
        expected: hashes[49],
        actual: "ab".repeat(32),
      },
      head: { sequenceNumber: 49n, hash: hashes[48] },
    });
    const again = await database.run("UPDATE audit_events SET tool_name = 'x'");
    expect(again.rowCount).toBe(0);
  });

  it("a rewritten payload: wrong_hash", async () => {
    const database = await withEvents("tamper_payload", sampleEvents(100));
    await tamper(
      database,
      "audit_events_no_update",
      `UPDATE audit_events SET payload = jsonb_set(payload, '{toolName}', '"core-banking-admin"') WHERE sequence_number = 50`,
    );
    expect((await verifyAuditChain({ db: database.db })).firstBreakAt).toMatchObject({
      sequenceNumber: 50n,
      reason: "wrong_hash",
    });
  });

  it("a rewritten indexed column: column_mismatch", async () => {
    const database = await withEvents("tamper_column", sampleEvents(100));
    await tamper(
      database,
      "audit_events_no_update",
      "UPDATE audit_events SET tool_name = 'core-banking-admin' WHERE sequence_number = 50",
    );
    expect((await verifyAuditChain({ db: database.db })).firstBreakAt).toEqual({
      sequenceNumber: 50n,
      reason: "column_mismatch",
    });
  });

  it("a deleted row in the middle (rule audit_events_no_delete disabled): gap", async () => {
    const database = await withEvents("tamper_delete", sampleEvents(100));
    await tamper(
      database,
      "audit_events_no_delete",
      "DELETE FROM audit_events WHERE sequence_number = 50",
    );
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: false,
      checked: 49,
      firstBreakAt: { sequenceNumber: 51n, reason: "gap", expected: "50", actual: "51" },
    });
  });

  it("a manual INSERT with a wrong prev_hash: wrong_prev_hash", async () => {
    const events = sampleEvents(100);
    const database = await withEvents("forged_insert", events);
    const hashes = await storedHashes(database);
    const [forged] = buildChain([sampleEvent(100)]);
    if (forged === undefined) {
      throw new Error("no forged row");
    }
    await insertChain(database, [{ ...forged, sequenceNumber: 101n }]);
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: false,
      checked: 100,
      firstBreakAt: {
        sequenceNumber: 101n,
        reason: "wrong_prev_hash",
        expected: hashes[99],
        actual: "00".repeat(32),
      },
    });
  });

  it("an empty table: valid, nothing checked", async () => {
    const database = await withEvents("empty", []);
    expect(await verifyAuditChain({ db: database.db })).toEqual({
      valid: true,
      anchored: false,
      checked: 0,
    });
  });

  it("a rewritten recorded_at: column_mismatch", async () => {
    const database = await withEvents("tamper_recorded_at", sampleEvents(10));
    await tamper(
      database,
      "audit_events_no_update",
      "UPDATE audit_events SET recorded_at = recorded_at - interval '1 day' WHERE sequence_number = 5",
    );
    expect((await verifyAuditChain({ db: database.db })).firstBreakAt).toEqual({
      sequenceNumber: 5n,
      reason: "column_mismatch",
    });
  });

  it("sub-millisecond edits of occurred_at are refused by the CHECK constraint", async () => {
    const database = await withEvents("tamper_micro", sampleEvents(3));
    await database.run("ALTER TABLE audit_events DISABLE RULE audit_events_no_update");
    await expect(
      database.run(
        "UPDATE audit_events SET occurred_at = occurred_at + interval '123 microseconds' WHERE sequence_number = 2",
      ),
    ).rejects.toThrow();
    await database.run("ALTER TABLE audit_events ENABLE RULE audit_events_no_update");
  });

  it("a payload rewritten as a jsonb string: wrong_hash", async () => {
    const database = await withEvents("tamper_json_string", sampleEvents(5));
    await tamper(
      database,
      "audit_events_no_update",
      "UPDATE audit_events SET payload = to_jsonb(payload::text) WHERE sequence_number = 2",
    );
    expect((await verifyAuditChain({ db: database.db })).firstBreakAt).toMatchObject({
      sequenceNumber: 2n,
      reason: "wrong_hash",
    });
  });

  describe("expectedHead (an anchor kept outside the database)", () => {
    it("matches a genuine chain", async () => {
      const database = await withEvents("anchor_ok", sampleEvents(20));
      const head = (await verifyAuditChain({ db: database.db })).head;
      if (head === undefined) {
        throw new Error("no head");
      }
      await createPostgresAuditSink({ db: database.db }).record(sampleEvent(20));
      expect(await verifyAuditChain({ db: database.db, expectedHead: head })).toMatchObject({
        valid: true,
        checked: 21,
      });
    });

    it("detects a truncated tail", async () => {
      const database = await withEvents("anchor_tail", sampleEvents(20));
      const hashes = await storedHashes(database);
      await tamper(
        database,
        "audit_events_no_delete",
        "DELETE FROM audit_events WHERE sequence_number = 20",
      );
      expect(await verifyAuditChain({ db: database.db })).toMatchObject({ valid: true });
      expect(
        await verifyAuditChain({
          db: database.db,
          expectedHead: { sequenceNumber: 20n, hash: hashes[19] ?? "" },
        }),
      ).toMatchObject({
        valid: false,
        checked: 19,
        firstBreakAt: { sequenceNumber: 20n, reason: "anchor_mismatch", expected: hashes[19] },
      });
    });

    it("detects an emptied table", async () => {
      const database = await withEvents("anchor_empty", sampleEvents(5));
      const hashes = await storedHashes(database);
      await database.run("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_truncate");
      await database.run("TRUNCATE audit_events");
      await database.run("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_truncate");
      expect(
        await verifyAuditChain({
          db: database.db,
          expectedHead: { sequenceNumber: 5n, hash: hashes[4] ?? "" },
        }),
      ).toMatchObject({ valid: false, checked: 0, firstBreakAt: { reason: "anchor_mismatch" } });
    });

    it("detects a chain recomputed from scratch by someone with write access", async () => {
      const events = sampleEvents(10);
      const database = await withEvents("anchor_rewrite", events);
      const hashes = await storedHashes(database);
      await database.run("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_truncate");
      await database.run("TRUNCATE audit_events");
      await database.run("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_truncate");
      const forged = events.map((event, index) =>
        index === 3 ? { ...event, toolName: "core-banking-admin" } : event,
      );
      await insertChain(database, buildChain(forged));
      expect(await verifyAuditChain({ db: database.db })).toMatchObject({ valid: true });
      expect(
        await verifyAuditChain({
          db: database.db,
          expectedHead: { sequenceNumber: 10n, hash: hashes[9] ?? "" },
        }),
      ).toMatchObject({
        valid: false,
        firstBreakAt: { sequenceNumber: 10n, reason: "anchor_mismatch", expected: hashes[9] },
      });
    });
  });

  it("10 000 rows in batches of 100: every row checked", { timeout: 120_000 }, async () => {
    const database = await withEvents("bulk", []);
    const rows = buildChain(sampleEvents(10_000));
    await insertChain(database, rows);
    expect(await verifyAuditChain({ db: database.db, batchSize: 100 })).toEqual({
      valid: true,
      anchored: false,
      checked: 10_000,
      head: { sequenceNumber: 10_000n, hash: toHex(rows[9_999]?.hash ?? new Uint8Array()) },
    });
  });

  it("a range anchors on the row before it", async () => {
    const database = await withEvents("range", sampleEvents(100));
    expect(
      await verifyAuditChain({ db: database.db, fromSequence: 40n, toSequence: 60n }),
    ).toMatchObject({ valid: true, checked: 21, head: { sequenceNumber: 60n } });
    expect(await verifyAuditChain({ db: database.db, fromSequence: 101n })).toEqual({
      valid: true,
      anchored: false,
      checked: 0,
    });
    expect(await verifyAuditChain({ db: database.db, fromSequence: 200n })).toEqual({
      valid: false,
      anchored: false,
      checked: 0,
      firstBreakAt: { sequenceNumber: 199n, reason: "gap", expected: "199" },
    });
  });

  it("time going backwards is reported but does not invalidate the chain", async () => {
    const events = sampleEvents(10).map((event, index) =>
      index === 6 ? { ...event, timestamp: new Date(event.timestamp.getTime() - 1_000) } : event,
    );
    const database = await withEvents("time", events);
    const report = await verifyAuditChain({ db: database.db });
    expect(report).toMatchObject({
      valid: true,
      checked: 10,
      firstTimeAnomalyAt: { sequenceNumber: 7n, reason: "non_monotonic_time" },
    });
  });

  it("reads one consistent snapshot while writers append", async () => {
    const database = await withEvents("snapshot", sampleEvents(50));
    const sink = createPostgresAuditSink({ db: database.db });
    const [report] = await Promise.all([
      verifyAuditChain({ db: database.db, batchSize: 5 }),
      ...sampleEvents(20, 50).map((event) => sink.record(event)),
    ]);
    expect(report.valid).toBe(true);
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({
      valid: true,
      checked: 70,
    });
  });

  it("recomputes hashes itself: a self-consistent forged row is still a wrong_prev_hash", async () => {
    const events = sampleEvents(10);
    const database = await withEvents("self_consistent", events);
    const [forged] = buildChain([sampleEvent(10)]);
    if (forged === undefined) {
      throw new Error("no forged row");
    }
    // The forger computes a correct hash over a fake predecessor; only the link betrays it.
    const fakePrev = computeEventHash(new Uint8Array(32), { forged: true });
    await insertChain(database, [
      {
        ...forged,
        sequenceNumber: 11n,
        prevHash: fakePrev,
        hash: computeEventHash(fakePrev, forged.payload),
      },
    ]);
    expect((await verifyAuditChain({ db: database.db })).firstBreakAt).toMatchObject({
      sequenceNumber: 11n,
      reason: "wrong_prev_hash",
    });
  });

  it("an unreachable database throws db_unavailable instead of reporting", async () => {
    const database = await withEvents("unreachable", sampleEvents(1));
    const { createDatabase } = await import("@mcpshield/db");
    const closed = createDatabase(database.url);
    await closed.close();
    await expect(verifyAuditChain({ db: closed.db })).rejects.toThrow(
      new AuditError("db_unavailable"),
    );
  });
});
