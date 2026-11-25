import type { Database } from "@mcpshield/db";
import { describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import { createPostgresAuditSink } from "./postgres-sink";
import { sampleEvent } from "./test-chain";
import { verifyAuditChain } from "./verify";

/** Unit tests without Postgres: a stand-in `db` whose transaction fails as the driver would. */

function failingDb(error: Error): Database {
  return { transaction: () => Promise.reject(error) } as unknown as Database;
}

/** Shape of drizzle's DrizzleQueryError: SQL and parameters in the message, driver error in cause. */
function drizzleError(code: string): Error {
  const cause = Object.assign(new Error("duplicate key value violates unique constraint"), {
    code,
    detail: "Failing row contains (1, credit-bot, ...)",
  });
  return Object.assign(
    new Error('Failed query: insert into "audit_events" ... params: credit-bot,aigerim'),
    { cause },
  );
}

describe("createPostgresAuditSink: failure mapping (no retry, no leak)", () => {
  it.each([
    ["40001 serialization failure", "40001", "serialization_failure"],
    ["40P01 deadlock", "40P01", "serialization_failure"],
    ["23505 duplicate sequence number", "23505", "serialization_failure"],
    ["55P03 lock timeout", "55P03", "db_unavailable"],
    ["57014 statement timeout", "57014", "db_unavailable"],
    ["08006 connection failure", "08006", "db_unavailable"],
  ] as const)("%s -> %s", async (_case, code, expected) => {
    let attempts = 0;
    const db = {
      transaction: () => {
        attempts += 1;
        return Promise.reject(drizzleError(code));
      },
    } as unknown as Database;
    const error: unknown = await createPostgresAuditSink({ db })
      .record(sampleEvent(0))
      .catch((caught: unknown) => caught);
    expect(error).toEqual(new AuditError(expected));
    expect(attempts).toBe(1);
    expect(String(error)).toBe(`AuditError: ${expected}`);
  });

  it("an error without a SQLSTATE (pool ended, ECONNREFUSED) -> db_unavailable", async () => {
    for (const cause of [
      new Error("Cannot use a pool after calling end on the pool"),
      Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:5432"), { code: "ECONNREFUSED" }),
      Object.assign(new Error("wrapped"), { cause: { code: 42 } }),
    ]) {
      await expect(
        createPostgresAuditSink({ db: failingDb(cause) }).record(sampleEvent(0)),
      ).rejects.toThrow(new AuditError("db_unavailable"));
    }
  });

  it("validates the event before opening a transaction", async () => {
    let opened = false;
    const db = {
      transaction: () => {
        opened = true;
        return Promise.resolve();
      },
    } as unknown as Database;
    const event = { ...sampleEvent(0), kind: "login" } as unknown as Parameters<
      ReturnType<typeof createPostgresAuditSink>["record"]
    >[0];
    await expect(createPostgresAuditSink({ db }).record(event)).rejects.toThrow(
      new AuditError("invalid_event"),
    );
    expect(opened).toBe(false);
  });

  it("a Proxy whose traps throw: invalid_event, the caller's error does not escape", async () => {
    const hostile = new Proxy(
      {},
      {
        get: () => {
          throw new Error("secret from proxy");
        },
        ownKeys: () => {
          throw new Error("secret from proxy");
        },
      },
    );
    const error: unknown = await createPostgresAuditSink({ db: failingDb(new Error("x")) })
      .record(
        hostile as unknown as Parameters<ReturnType<typeof createPostgresAuditSink>["record"]>[0],
      )
      .catch((caught: unknown) => caught);
    expect(error).toEqual(new AuditError("invalid_event"));
  });

  it.each([
    ["timeoutMs below 1000", { timeoutMs: 999 }],
    ["timeoutMs above 60000", { timeoutMs: 60_001 }],
    ["fractional timeoutMs", { timeoutMs: 1_500.5 }],
  ])("rejects a config with %s", (_case, extra) => {
    expect(() => createPostgresAuditSink({ db: failingDb(new Error("x")), ...extra })).toThrow(
      new AuditError("invalid_argument"),
    );
  });

  it.each([
    ["a db without transaction()", { db: {} }],
    ["a missing db", { db: undefined }],
    ["a null db", { db: null }],
    ["no config object", null],
  ])("rejects %s", (_case, config) => {
    expect(() =>
      createPostgresAuditSink(config as unknown as Parameters<typeof createPostgresAuditSink>[0]),
    ).toThrow(new AuditError("invalid_argument"));
  });
});

describe("verifyAuditChain: arguments are checked before the database is touched", () => {
  it.each([
    ["fromSequence 0", { fromSequence: 0n }],
    ["toSequence before fromSequence", { fromSequence: 10n, toSequence: 9n }],
    ["batchSize 0", { batchSize: 0 }],
    ["batchSize above 10000", { batchSize: 10_001 }],
    ["timeoutMs below 1000", { timeoutMs: 999 }],
    ["an expectedHead hash that is not hex", { expectedHead: { sequenceNumber: 1n, hash: "zz" } }],
    [
      "an expectedHead outside the range",
      { toSequence: 5n, expectedHead: { sequenceNumber: 6n, hash: "a".repeat(64) } },
    ],
  ])("%s -> invalid_argument", async (_case, extra) => {
    let opened = false;
    const db = {
      transaction: () => {
        opened = true;
        return Promise.resolve();
      },
    } as unknown as Database;
    await expect(verifyAuditChain({ db, ...extra })).rejects.toThrow(
      new AuditError("invalid_argument"),
    );
    expect(opened).toBe(false);
  });

  it("a failing read throws db_unavailable instead of reporting a chain", async () => {
    await expect(verifyAuditChain({ db: failingDb(drizzleError("57P01")) })).rejects.toThrow(
      new AuditError("db_unavailable"),
    );
  });
});
