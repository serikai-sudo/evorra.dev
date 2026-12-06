import { randomUUID } from "node:crypto";

import { auditEvents, createDatabase } from "@mcpshield/db";
import { asc, sql } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";

import { AuditError } from "./errors";
import { prepareEvent } from "./event";
import { computeEventHash, toHex } from "./hash";
import { createPostgresAuditSink } from "./postgres-sink";
import { sampleEvent, sampleEvents } from "./test-chain";
import { createTestDatabase, type TestDatabase } from "./test-database";
import type { AuditEvent } from "./types";
import { verifyAuditChain } from "./verify";

/** Requires a live Postgres (pnpm db:up && pnpm db:migrate); not part of the main gate. */

const databases: TestDatabase[] = [];

async function fresh(label: string): Promise<TestDatabase> {
  const database = await createTestDatabase(label);
  databases.push(database);
  return database;
}

afterEach(async () => {
  await Promise.all(databases.splice(0).map((database) => database.dispose()));
});

const countSchema = z.object({ count: z.coerce.number() });

async function rowCount(database: TestDatabase): Promise<number> {
  const { rows } = await database.run("SELECT count(*) AS count FROM audit_events");
  return countSchema.parse(rows[0]).count;
}

async function storedRows(database: TestDatabase) {
  return database.db.select().from(auditEvents).orderBy(asc(auditEvents.sequenceNumber));
}

function sequence(count: number): bigint[] {
  return Array.from({ length: count }, (_, index) => BigInt(index + 1));
}

describe("createPostgresAuditSink", () => {
  it("writes 10 events: sequence 1..10, linked hashes, payload and columns as hashed", async () => {
    const database = await fresh("ten");
    const sink = createPostgresAuditSink({ db: database.db });
    const events = sampleEvents(10);
    for (const event of events) {
      await sink.record(event);
    }
    const rows = await storedRows(database);
    expect(rows.map((row) => row.sequenceNumber)).toEqual(sequence(10));
    expect(toHex(rows[0]?.prevHash ?? new Uint8Array())).toBe("00".repeat(32));
    rows.forEach((row, index) => {
      const prepared = prepareEvent(events[index]);
      expect(row.payload).toEqual({
        ...prepared.payload,
        recordedAt: row.recordedAt.toISOString(),
      });
      expect(row).toMatchObject(prepared.columns);
      expect(toHex(row.hash)).toBe(toHex(computeEventHash(row.prevHash, row.payload)));
      if (index > 0) {
        expect(toHex(row.prevHash)).toBe(toHex(rows[index - 1]?.hash ?? new Uint8Array()));
        expect(row.recordedAt.getTime()).toBeGreaterThanOrEqual(
          rows[index - 1]?.recordedAt.getTime() ?? 0,
        );
      }
    });
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({ valid: true, checked: 10 });
  });

  it("UPDATE is silently swallowed by the rule", async () => {
    const database = await fresh("update");
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(3)) {
      await sink.record(event);
    }
    const before = await storedRows(database);
    const result = await database.run(
      "UPDATE audit_events SET tool_name = 'forged', hash = '\\x00'::bytea",
    );
    expect(result.rowCount).toBe(0);
    expect(await storedRows(database)).toEqual(before);
    expect((await verifyAuditChain({ db: database.db })).valid).toBe(true);
  });

  it("DELETE is silently swallowed by the rule", async () => {
    const database = await fresh("delete");
    const sink = createPostgresAuditSink({ db: database.db });
    for (const event of sampleEvents(3)) {
      await sink.record(event);
    }
    const result = await database.run("DELETE FROM audit_events WHERE sequence_number = 2");
    expect(result.rowCount).toBe(0);
    expect(await rowCount(database)).toBe(3);
  });

  it("TRUNCATE raises", async () => {
    const database = await fresh("truncate");
    await createPostgresAuditSink({ db: database.db }).record(sampleEvent(0));
    await expect(database.run("TRUNCATE audit_events")).rejects.toThrow();
    const { rows } = await database.run(
      "SELECT 1 FROM pg_trigger WHERE tgname = 'audit_events_no_truncate'",
    );
    expect(rows).toHaveLength(1);
    expect(await rowCount(database)).toBe(1);
  });

  it("20 concurrent records: all written, unique contiguous sequence, valid chain", async () => {
    const database = await fresh("parallel");
    const sink = createPostgresAuditSink({ db: database.db });
    const events = sampleEvents(20);
    await Promise.all(events.map((event) => sink.record(event)));
    const rows = await storedRows(database);
    expect(rows.map((row) => row.sequenceNumber)).toEqual(sequence(20));
    expect(new Set(rows.map((row) => toHex(row.prevHash))).size).toBe(20);
    expect(new Set(rows.map((row) => row.requestId))).toEqual(
      new Set(events.map((event) => event.requestId)),
    );
    expect(await verifyAuditChain({ db: database.db })).toMatchObject({ valid: true, checked: 20 });
  });

  it("two connection pools (two processes) writing concurrently keep one chain", async () => {
    const database = await fresh("two_pools");
    const second = createDatabase(database.url);
    try {
      const first = createPostgresAuditSink({ db: database.db });
      const other = createPostgresAuditSink({ db: second.db });
      await Promise.all(
        sampleEvents(30).map((event, index) => (index % 2 === 0 ? first : other).record(event)),
      );
      expect(await verifyAuditChain({ db: database.db })).toMatchObject({
        valid: true,
        checked: 30,
      });
    } finally {
      await second.close();
    }
  });

  it("a function inside the event: invalid_event, nothing written", async () => {
    const database = await fresh("function");
    const sink = createPostgresAuditSink({ db: database.db });
    const event = { ...sampleEvent(0), agentId: () => "x" } as unknown as AuditEvent;
    await expect(sink.record(event)).rejects.toThrow(new AuditError("invalid_event"));
    expect(await rowCount(database)).toBe(0);
  });

  it("a non-canonicalizable value: non_canonicalizable_payload, nothing written", async () => {
    const database = await fresh("nul");
    const sink = createPostgresAuditSink({ db: database.db });
    const event: AuditEvent = {
      kind: "authorize",
      requestId: "r-1",
      toolName: "credit-dossier-read",
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: `credit${String.fromCodePoint(0)}bot`,
      timestamp: new Date(Date.UTC(2026, 10, 25)),
    };
    await expect(sink.record(event)).rejects.toThrow(new AuditError("non_canonicalizable_payload"));
    expect(await rowCount(database)).toBe(0);
  });

  it("an insert-only writer role (SELECT, INSERT; UPDATE only on the empty lock table) suffices", async () => {
    const database = await fresh("least_privilege");
    const role = `audit_writer_${String(process.pid)}`;
    const password = randomUUID();
    await database.run(`DROP ROLE IF EXISTS ${role}`);
    await database.run(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
    const url = new URL(database.url);
    url.username = role;
    url.password = password;
    const writer = createDatabase(url.toString());
    try {
      await database.run("INSERT INTO workspaces (id, name) VALUES ('writer', 'Writer')");
      await database.run(`ALTER ROLE ${role} SET evorra.workspace_id = 'writer'`);
      await database.run(
        `CREATE POLICY dedicated_writer ON audit_events TO ${role} USING (workspace_id = 'writer')`,
      );
      await database.run(`GRANT SELECT, INSERT ON audit_events TO ${role}`);
      await database.run(`GRANT UPDATE ON audit_chain_lock TO ${role}`);
      const sink = createPostgresAuditSink({ db: writer.db });
      await Promise.all(sampleEvents(10).map((event) => sink.record(event)));
      expect(await verifyAuditChain({ db: writer.db })).toMatchObject({ valid: true, checked: 10 });
      await expect(
        writer.db.execute(sql`ALTER TABLE audit_events DISABLE RULE audit_events_no_update`),
      ).rejects.toThrow();
      await expect(writer.db.execute(sql`TRUNCATE audit_events`)).rejects.toThrow();
    } finally {
      await writer.close();
      await database.run("DROP POLICY IF EXISTS dedicated_writer ON audit_events");
      await database.run(`REVOKE ALL ON audit_events, audit_chain_lock FROM ${role}`);
      await database.run(`DROP ROLE ${role}`);
    }
  });

  it("a throwing getter in the event: invalid_event, the caller's error does not escape", async () => {
    const database = await fresh("getter");
    const sink = createPostgresAuditSink({ db: database.db });
    const event = { ...sampleEvent(0) };
    Object.defineProperty(event, "agentId", {
      enumerable: true,
      get: () => {
        throw new Error("secret from getter");
      },
    });
    const error: unknown = await sink.record(event).catch((caught: unknown) => caught);
    expect(error).toEqual(new AuditError("invalid_event"));
    expect(await rowCount(database)).toBe(0);
  });

  it("database unavailable (closed pool): db_unavailable, message is the code only", async () => {
    const database = await fresh("closed");
    const closed = createDatabase(database.url);
    await closed.close();
    const sink = createPostgresAuditSink({ db: closed.db });
    const error: unknown = await sink.record(sampleEvent(0)).catch((caught: unknown) => caught);
    expect(error).toEqual(new AuditError("db_unavailable"));
    expect(String(error)).toBe("AuditError: db_unavailable");
    expect(await rowCount(database)).toBe(0);
  });

  it("a writer blocked longer than timeoutMs fails closed and leaks nothing", async () => {
    const database = await fresh("lock_timeout");
    const other = createDatabase(database.url);
    try {
      const sink = createPostgresAuditSink({ db: database.db, timeoutMs: 1_000 });
      await other.db.transaction(async (tx) => {
        await tx.execute(sql`LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE`);
        const error: unknown = await sink.record(sampleEvent(0)).catch((caught: unknown) => caught);
        expect(error).toEqual(new AuditError("db_unavailable"));
        expect(String(error)).not.toContain("credit-bot");
      });
      await sink.record(sampleEvent(1));
      expect(await rowCount(database)).toBe(1);
    } finally {
      await other.close();
    }
  });
});
