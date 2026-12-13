import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createKzBvuRegistryCollector } from "./kz-bvu-registry";
import { KZ_BVU_REGISTRY, KZ_BVU_SNAPSHOT_DATE, type KzBank } from "./kz-bvu-registry-data";
import type { CollectKzBvuRegistryResult } from "./types";

/**
 * The `kz_bvu_registry` collector, with the database faked.
 *
 * The writes themselves are proved against a real PostgreSQL in
 * `kz-bvu-registry.integration.test.ts`, which is also where the row is read back and the table's
 * own CHECKs get a say. What is pinned here is the reasoning: who is refused and in which order,
 * that nothing past a malformed input touches the database at all, and — through an ordered log of
 * everything the fake was asked to do — that the application is read before the deduplication
 * check, that the deduplication check comes before the insert, and that every refusal decided
 * before the insert leaves no insert behind.
 *
 * No test here names a BIN from the seeded registry. The one `match` case reads its input out of
 * `KZ_BVU_REGISTRY`, so renaming or renumbering a seeded bank cannot make this suite pass for the
 * wrong reason, and adding the remaining nineteen banks changes nothing in this file.
 *
 * Mutation probes this suite is built to catch: drop the state check and
 * `application_not_collecting` has no case left that reaches it; drop the deduplication select and
 * `already_active` is only reachable through the `23505` race; drop the `signalId` shape check and a
 * broken `idSource` reaches the insert; drop the whole-millisecond check on the clock and a `Date`
 * whose `getTime` lies reaches the insert, where `tenant_application_signals_collected_at_ms` would
 * refuse it. An earlier draft coerced that instant with `Math.floor` instead of refusing it; the
 * probe showed the line was unreachable, because `new Date(t + 0.75)` is already `t`.
 */

const APPLICATION = "app_AAAAAAAAAAAAAAAAAAAAAA";
const SIGNAL = "sig_BBBBBBBBBBBBBBBBBBBBBB";
const NOW = 1_700_000_000_000;
const TTL_MS = 30 * 24 * 60 * 60 * 1000;

/** Twelve digits that no Kazakh BIN starts with. The premise is asserted, not assumed. */
const UNKNOWN_BIN = "000000000000";

/** The first seeded bank, read from the data rather than restated. */
function firstSeededBank(): KzBank {
  const first = [...KZ_BVU_REGISTRY.values()][0];
  if (first === undefined) {
    throw new Error("the seeded registry is empty");
  }
  return first;
}

const SEEDED = firstSeededBank();

type Row = Record<string, unknown>;

/** One queued answer, labelled with the table it belongs to so a reordering cannot pass. */
type Answer = { readonly table: string; readonly rows: readonly Row[] };

function tableName(table: unknown): string {
  for (const symbol of Object.getOwnPropertySymbols(table)) {
    if (symbol.description?.includes("Name") === true) {
      const value: unknown = (table as Record<symbol, unknown>)[symbol];
      if (typeof value === "string") {
        return value;
      }
    }
  }
  throw new Error("not a table");
}

const APPLICATIONS = tableName(tenantApplications);
const SIGNALS = tableName(tenantApplicationSignals);

function answer(table: unknown, rows: readonly Row[]): Answer {
  return { table: tableName(table), rows };
}

type Fake = {
  readonly tx: DatabaseTransaction;
  /** Everything the collector was asked to do, in order. */
  readonly log: string[];
  /** The clauses each select carried, so dropping the row lock cannot pass unnoticed. */
  readonly modifiers: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
};

/**
 * Enough of drizzle for one collector.
 *
 * The cast is the repository's pattern for a fake transaction (`role-change-register.test.ts` does
 * the same): drizzle's select builder is generic over the field map and the dialect, and an
 * honestly typed hand-written implementation of it is not writable. The cast is the reason the
 * integration suite exists — nothing here proves the SQL, only the order and the decisions.
 */
function fakeTx(options: {
  readonly answers?: readonly Answer[];
  readonly failAt?: string;
  readonly error?: Error;
}): Fake {
  const queue = [...(options.answers ?? [])];
  const log: string[] = [];
  const modifiers: string[] = [];
  const inserts: { table: string; values: Row }[] = [];

  const take = (table: unknown): readonly Row[] => {
    const name = tableName(table);
    log.push(`select:${name}`);
    const next = queue.shift();
    if (next === undefined) {
      throw new Error(`unexpected select on ${name}`);
    }
    if (next.table !== name) {
      throw new Error(`expected select on ${next.table}, got ${name}`);
    }
    if (options.failAt === `select:${name}`) {
      throw options.error ?? new Error("select failed");
    }
    return next.rows;
  };

  const tx = {
    select: () => ({
      from: (table: unknown) => {
        const name = tableName(table);
        const rows = take(table);
        const builder = {
          where: () => builder,
          limit: (count: number) => {
            modifiers.push(`${name}:limit:${String(count)}`);
            return builder;
          },
          for: (strength: string) => {
            modifiers.push(`${name}:for:${strength}`);
            return builder;
          },
          then: (resolve: (value: readonly Row[]) => unknown) =>
            Promise.resolve(rows).then(resolve),
        };
        return builder;
      },
    }),
    insert: (table: unknown) => ({
      values: (values: Row) => {
        const name = tableName(table);
        log.push(`insert:${name}`);
        if (options.failAt === `insert:${name}`) {
          return Promise.reject(options.error ?? new Error("insert failed"));
        }
        inserts.push({ table: name, values });
        return Promise.resolve(undefined);
      },
    }),
  } as unknown as DatabaseTransaction;

  return { tx, log, modifiers, inserts };
}

function sqlError(code: string): Error {
  const error = new Error("query failed");
  return Object.assign(error, { code });
}

function collector(
  overrides: {
    readonly clock?: () => Date;
    readonly idSource?: () => string;
    readonly signalTtlMs?: number;
  } = {},
): ReturnType<typeof createKzBvuRegistryCollector> {
  return createKzBvuRegistryCollector({
    clock: overrides.clock ?? (() => new Date(NOW)),
    idSource: overrides.idSource ?? (() => SIGNAL),
    signalTtlMs: overrides.signalTtlMs ?? TTL_MS,
  });
}

/** An application that is ready to be screened, plus no active signal of this kind. */
function readyAnswers(): readonly Answer[] {
  return [
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
  ];
}

async function collect(fake: Fake, bin: string, applicationId: string = APPLICATION) {
  return collector().collect(fake.tx, { applicationId, bin });
}

/**
 * Stubs stderr and collects what the collector wrote there. Restored in `afterEach` rather than at
 * the end of each test, so a failing assertion cannot leave the stream stubbed for the next one.
 */
function captureStderr(): () => string[] {
  const lines: string[] = [];
  vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
    lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  });
  return () => [...lines];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("createKzBvuRegistryCollector", () => {
  it("records a match for a seeded BIN and reads the application before anything else", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({
      ok: true,
      signalId: SIGNAL,
      outcome: "match",
      bankName: SEEDED.name,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`, `insert:${SIGNALS}`]);
    expect(fake.inserts).toEqual([
      {
        table: SIGNALS,
        values: {
          id: SIGNAL,
          applicationId: APPLICATION,
          signalKind: "kz_bvu_registry",
          outcome: "match",
          payload: {
            matched_name: SEEDED.name,
            matched_bin: SEEDED.bin,
            snapshot_date: KZ_BVU_SNAPSHOT_DATE,
          },
          source: "kz_bvu_registry:v1",
          collectedAt: new Date(NOW),
          expiresAt: new Date(NOW + TTL_MS),
        },
      },
    ]);
  });

  it("records a no_match for a BIN the snapshot does not hold, and names no bank", async () => {
    expect(KZ_BVU_REGISTRY.has(UNKNOWN_BIN)).toBe(false);
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, UNKNOWN_BIN);

    expect(result).toEqual({
      ok: true,
      signalId: SIGNAL,
      outcome: "no_match",
      bankName: null,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect(fake.inserts[0]?.values["payload"]).toEqual({ snapshot_date: KZ_BVU_SNAPSHOT_DATE });
    expect(fake.inserts[0]?.values["outcome"]).toBe("no_match");
  });

  it("locks the application row and bounds the deduplication read", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, UNKNOWN_BIN);

    expect(fake.modifiers).toEqual([`${APPLICATIONS}:for:update`, `${SIGNALS}:limit:1`]);
  });

  it.each([
    ["three digits", "123"],
    ["a letter in the last position", "12345678901a"],
    ["empty", ""],
    ["thirteen digits", "1234567890123"],
    ["eleven digits", "12345678901"],
    ["spaced", "971240 001315"],
  ])("refuses a BIN that is %s without touching the database", async (_label, bin) => {
    const fake = fakeTx({});

    const result = await collect(fake, bin);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it.each([
    ["the wrong prefix", "inv_AAAAAAAAAAAAAAAAAAAAAA"],
    ["empty", ""],
    ["a space inside", "app_AAAAAAAAAAAAAAAAAAAA A"],
    ["too short", "app_AAAAAAAAAAAAAAAAAAAAA"],
    ["a signal id", SIGNAL],
  ])("refuses an application id with %s without touching the database", async (_label, id) => {
    const fake = fakeTx({});

    const result = await collect(fake, UNKNOWN_BIN, id);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("refuses an input carrying a field it does not read", async () => {
    const fake = fakeTx({});

    const result = await collector().collect(fake.tx, {
      applicationId: APPLICATION,
      bin: UNKNOWN_BIN,
      signalKind: "ofac_sdn",
    } as Parameters<ReturnType<typeof createKzBvuRegistryCollector>["collect"]>[1]);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("refuses an application that is not there, after one read", async () => {
    const fake = fakeTx({ answers: [answer(tenantApplications, [])] });

    const result = await collect(fake, UNKNOWN_BIN);

    expect(result).toEqual({ ok: false, code: "application_not_found" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`]);
    expect(fake.inserts).toEqual([]);
  });

  it.each([["submitted"], ["decided"], ["provisioned"], ["archived"]])(
    "refuses an application in state %s",
    async (state) => {
      const fake = fakeTx({ answers: [answer(tenantApplications, [{ state }])] });

      const result = await collect(fake, SEEDED.bin);

      expect(result).toEqual({ ok: false, code: "application_not_collecting" });
      expect(fake.log).toEqual([`select:${APPLICATIONS}`]);
      expect(fake.inserts).toEqual([]);
    },
  );

  it("refuses when an active signal of this kind is already recorded", async () => {
    const fake = fakeTx({
      answers: [
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: SIGNAL }]),
      ],
    });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`]);
    expect(fake.inserts).toEqual([]);
  });

  it("reads a lost race off the unique violation rather than reporting it as a fault", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: sqlError("23505"),
    });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(stderr()).toEqual([]);
  });

  it("reports a database that is down as unavailable and names only the SQLSTATE", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: sqlError("08006"),
    });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toEqual([
      `${JSON.stringify({ kz_bvu_collector_unavailable: true, sqlstate: "08006" })}\n`,
    ]);
  });

  it("reports a failed read the same way, before any insert is attempted", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `select:${APPLICATIONS}`,
      error: sqlError("57014"),
    });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
    expect(stderr()).toEqual([
      `${JSON.stringify({ kz_bvu_collector_unavailable: true, sqlstate: "57014" })}\n`,
    ]);
  });

  it("finds the SQLSTATE through a wrapped driver error", async () => {
    const stderr = captureStderr();
    const wrapped = Object.assign(new Error("Failed query: insert into ..."), {
      cause: sqlError("23505"),
    });
    const fake = fakeTx({ answers: readyAnswers(), failAt: `insert:${SIGNALS}`, error: wrapped });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(stderr()).toEqual([]);
  });

  it("writes a null SQLSTATE rather than an error text when the failure carries none", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: new Error("Failed query: insert into tenant_application_signals ... params: app_x"),
    });

    const result = await collect(fake, SEEDED.bin);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toEqual([
      `${JSON.stringify({ kz_bvu_collector_unavailable: true, sqlstate: null })}\n`,
    ]);
    expect(stderr().join("")).not.toContain("Failed query");
  });

  it.each([
    ["the wrong prefix", "app_AAAAAAAAAAAAAAAAAAAAAA"],
    ["no prefix", "not-a-sig-id"],
    ["empty", ""],
    ["a space inside", "sig_AAAAAAAAAAAAAAAAAAAA A"],
  ])("refuses to insert an id with %s and blames its own configuration", async (_label, id) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collector({ idSource: () => id }).collect(fake.tx, {
      applicationId: APPLICATION,
      bin: SEEDED.bin,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`]);
    expect(fake.inserts).toEqual([]);
  });

  /**
   * A `Date` cannot carry a fraction of a millisecond: its constructor truncates. So this is not a
   * test of the collector rounding anything — it is the reason the collector does not try to, and it
   * fails if `Date` ever stops behaving this way.
   */
  it("records a whole millisecond from a clock built on a finer instant", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collector({ clock: () => new Date(NOW + 0.75) }).collect(fake.tx, {
      applicationId: APPLICATION,
      bin: SEEDED.bin,
    });

    if (!result.ok) {
      throw new Error("expected a reading");
    }
    expect(result.collectedAt.getTime() % 1).toBe(0);
    expect(result.collectedAt.getTime()).toBe(NOW);
    expect(fake.inserts[0]?.values["collectedAt"]).toEqual(new Date(NOW));
  });

  /**
   * The reachable half: an object that is a `Date` but whose `getTime` is not a whole number of
   * milliseconds. `tenant_application_signals_collected_at_ms` would refuse the row, and a clock
   * that is wrong about the time must not have its answer rounded into something plausible.
   */
  it.each([
    ["a fraction", 0.5],
    ["no time at all", Number.NaN],
    ["an infinity", Number.POSITIVE_INFINITY],
  ])("refuses a clock whose instant is %s, before inserting", async (_label, offset) => {
    const fake = fakeTx({ answers: readyAnswers() });
    const lying = (): Date => Object.assign(new Date(NOW), { getTime: () => NOW + offset });

    const result = await collector({ clock: lying }).collect(fake.tx, {
      applicationId: APPLICATION,
      bin: SEEDED.bin,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
  });

  it("sets expiry exactly one lifetime after collection", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collector({ signalTtlMs: 1234 }).collect(fake.tx, {
      applicationId: APPLICATION,
      bin: SEEDED.bin,
    });

    if (!result.ok) {
      throw new Error("expected a reading");
    }
    expect(result.expiresAt.getTime() - result.collectedAt.getTime()).toBe(1234);
  });

  it.each([
    ["zero", 0],
    ["negative", -1],
    ["fractional", 1.5],
    ["not a number", Number.NaN],
    ["infinite", Number.POSITIVE_INFINITY],
    ["beyond the date range", 8_640_000_000_000_001],
  ])("refuses a lifetime that is %s before reading anything", async (_label, ttl) => {
    const fake = fakeTx({});

    const result = await collector({ signalTtlMs: ttl }).collect(fake.tx, {
      applicationId: APPLICATION,
      bin: SEEDED.bin,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toEqual([]);
  });

  it("gives the same answer twice for the same input", async () => {
    const results: CollectKzBvuRegistryResult[] = [];
    const logs: string[][] = [];
    for (let run = 0; run < 2; run += 1) {
      const fake = fakeTx({ answers: readyAnswers() });
      results.push(await collect(fake, SEEDED.bin));
      logs.push(fake.log);
    }

    expect(results[0]).toEqual(results[1]);
    expect(logs[0]).toEqual(logs[1]);
  });

  it("hands back a frozen reading", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.bin);

    expect(Object.isFrozen(result)).toBe(true);
  });

  it("names its kind and its version in every row it writes", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, UNKNOWN_BIN);

    expect(fake.inserts[0]?.values["signalKind"]).toBe("kz_bvu_registry");
    expect(fake.inserts[0]?.values["source"]).toBe("kz_bvu_registry:v1");
  });

  it("writes nothing from the applicant beyond the BIN it was given", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, SEEDED.bin);

    const payload = fake.inserts[0]?.values["payload"];
    expect(Object.keys(payload as Record<string, unknown>).sort()).toEqual([
      "matched_bin",
      "matched_name",
      "snapshot_date",
    ]);
  });

  it("exposes only collect", () => {
    const made = collector();

    expect(Object.keys(made)).toEqual(["collect"]);
    expect(Object.isFrozen(made)).toBe(true);
  });
});

describe("KZ_BVU_REGISTRY", () => {
  it("is keyed by the BIN of each entry", () => {
    for (const [key, bank] of KZ_BVU_REGISTRY) {
      expect(key).toBe(bank.bin);
    }
  });

  it("holds twelve digits and a non-empty name for every entry", () => {
    expect(KZ_BVU_REGISTRY.size).toBeGreaterThan(0);
    for (const bank of KZ_BVU_REGISTRY.values()) {
      expect(bank.bin).toMatch(/^[0-9]{12}$/);
      expect(bank.name.length).toBeGreaterThan(0);
      expect(["first_party", "directory_consensus"]).toContain(bank.verification);
    }
  });

  it("holds no duplicate names", () => {
    const names = [...KZ_BVU_REGISTRY.values()].map((bank) => bank.name);

    expect(new Set(names).size).toBe(names.length);
  });

  it("freezes each entry", () => {
    for (const bank of KZ_BVU_REGISTRY.values()) {
      expect(Object.isFrozen(bank)).toBe(true);
    }
  });

  it("names the day its entries were checked", () => {
    expect(KZ_BVU_SNAPSHOT_DATE).toMatch(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/);
  });
});
