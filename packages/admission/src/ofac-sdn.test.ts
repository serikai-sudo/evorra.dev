import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { afterEach, describe, expect, it, vi } from "vitest";

import { normalizeNameForScreening } from "./name-normalization";
import {
  OFAC_SDN_ENTRIES,
  OFAC_SDN_ENTRY_COUNT,
  OFAC_SDN_INDEX,
  OFAC_SDN_SNAPSHOT_DATE,
} from "./ofac-sdn-data";
import { createOfacSdnCollector } from "./ofac-sdn";
import {
  answer,
  captureStderr,
  fakeTx,
  sqlError,
  tableName,
  type Answer,
  type Fake,
} from "./test-support";
import type { CollectOfacSdnResult, SdnEntry } from "./types";

/**
 * The `ofac_sdn` collector, with the database faked.
 *
 * The writes are proved against a real PostgreSQL in `ofac-sdn.integration.test.ts`, which is also
 * where the row is read back and the table's own CHECKs get a say. What is pinned here is the
 * reasoning: who is refused and in which order, that nothing past a malformed input touches the
 * database at all, and — through an ordered log of everything the fake was asked to do — that the
 * application is read before the deduplication check, that the deduplication check comes before the
 * insert, and that every refusal decided before the insert leaves no insert behind.
 *
 * **No test here writes a seeded name as a literal.** Every name under test is read out of
 * `OFAC_SDN_ENTRIES` or derived from one, so renaming a listing, correcting an alias or adding the
 * rest of the list cannot make this suite pass for the wrong reason. The two strings that are
 * literals — an unknown company and a Cyrillic spelling — exist to be *absent* from the index, and
 * each asserts that premise before relying on it.
 *
 * Mutation probes this suite is built to catch: drop the `collecting` check and
 * `application_not_collecting` has no case left; drop the deduplication select and `already_active`
 * is reachable only through the `23505` race; drop the `signalId` shape check and a broken
 * `idSource` reaches the insert; read `23505` as a fault and a lost race becomes `unavailable`; drop
 * the whole-millisecond clock guard and a lying `Date` reaches the insert; drop the
 * empty-after-normalisation refinement and `"!!!"` becomes a `no_match` row that reads like a
 * screening of something.
 */

const APPLICATION = "app_AAAAAAAAAAAAAAAAAAAAAA";
const SIGNAL = "sig_BBBBBBBBBBBBBBBBBBBBBB";
const NOW = 1_700_000_000_000;

/** 24 hours, the lifetime this source's doc comment recommends. The collector has no default. */
const TTL_MS = 24 * 60 * 60 * 1000;

/** A company that is on no sanctions list. The premise is asserted, not assumed. */
const UNKNOWN_NAME = "Qarmet Steel Plant";

/** A Cyrillic spelling with no Cyrillic key of its own in the snapshot. Also asserted below. */
const CYRILLIC_SHORT_NAME = "Сбербанк";

const APPLICATIONS = tableName(tenantApplications);
const SIGNALS = tableName(tenantApplicationSignals);

function entryAt(position: number): SdnEntry {
  const entry = OFAC_SDN_ENTRIES[position];
  if (entry === undefined) {
    throw new Error(`the snapshot has no entry at ${String(position)}`);
  }
  return entry;
}

function firstAliasOf(entry: SdnEntry): string {
  const alias = entry.aliases[0];
  if (alias === undefined) {
    throw new Error(`listing ${entry.sdnUid} has no alias`);
  }
  return alias;
}

function entryOfType(entityType: SdnEntry["entityType"]): SdnEntry {
  const entry = OFAC_SDN_ENTRIES.find((candidate) => candidate.entityType === entityType);
  if (entry === undefined) {
    throw new Error(`the snapshot has no ${entityType} listing`);
  }
  return entry;
}

const SEEDED = entryAt(0);
const BY_UID: [uid: string, entry: SdnEntry][] = OFAC_SDN_ENTRIES.map((entry) => [
  entry.sdnUid,
  entry,
]);

function collector(
  overrides: {
    readonly clock?: () => Date;
    readonly idSource?: () => string;
    readonly signalTtlMs?: number;
  } = {},
): ReturnType<typeof createOfacSdnCollector> {
  return createOfacSdnCollector({
    clock: overrides.clock ?? (() => new Date(NOW)),
    idSource: overrides.idSource ?? (() => SIGNAL),
    signalTtlMs: overrides.signalTtlMs ?? TTL_MS,
  });
}

/** An application ready to be screened, plus no active signal of this kind. */
function readyAnswers(): readonly Answer[] {
  return [
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
  ];
}

async function collect(
  fake: Fake,
  legalName: string,
  applicationId: string = APPLICATION,
): Promise<CollectOfacSdnResult> {
  return collector().collect(fake.tx, { applicationId, legalName });
}

/** The payload of the one insert the collector made, as a mapping. */
function payloadOf(fake: Fake): Record<string, unknown> {
  const insert = fake.inserts[0];
  if (insert === undefined) {
    throw new Error("nothing was inserted");
  }
  const payload: unknown = insert.values["payload"];
  if (typeof payload !== "object" || payload === null) {
    throw new Error("the payload is not an object");
  }
  return payload as Record<string, unknown>;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the snapshot this suite screens against", () => {
  it("carries both of the Treasury's entity types", () => {
    const types = new Set(OFAC_SDN_ENTRIES.map((entry) => entry.entityType));
    expect([...types].sort()).toEqual(["entity", "individual"]);
  });

  it("gives every listing at least one alias, and most of them several", () => {
    expect(OFAC_SDN_ENTRIES.every((entry) => entry.aliases.length >= 1)).toBe(true);
    expect(
      OFAC_SDN_ENTRIES.filter((entry) => entry.aliases.length >= 2).length,
    ).toBeGreaterThanOrEqual(4);
  });

  it("indexes no name that normalises to nothing", () => {
    expect(OFAC_SDN_INDEX.has("")).toBe(false);
    for (const key of OFAC_SDN_INDEX.keys()) {
      expect(key).not.toBe("");
    }
  });

  it("maps every key to exactly one listing", () => {
    const keysPerUid = new Map<string, number>();
    for (const entry of OFAC_SDN_INDEX.values()) {
      keysPerUid.set(entry.sdnUid, (keysPerUid.get(entry.sdnUid) ?? 0) + 1);
    }
    const expected = OFAC_SDN_ENTRIES.reduce((total, entry) => total + 1 + entry.aliases.length, 0);
    expect(OFAC_SDN_INDEX.size).toBe(expected);
    expect(keysPerUid.size).toBe(OFAC_SDN_ENTRIES.length);
  });

  it("does not hold the strings this suite relies on being absent", () => {
    expect(OFAC_SDN_INDEX.has(normalizeNameForScreening(UNKNOWN_NAME))).toBe(false);
    expect(OFAC_SDN_INDEX.has(normalizeNameForScreening(CYRILLIC_SHORT_NAME))).toBe(false);
  });
});

describe("createOfacSdnCollector", () => {
  it("records a match for a listing's primary name and reads the application first", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({
      ok: true,
      signalId: SIGNAL,
      outcome: "match",
      sdnEntry: SEEDED,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`, `insert:${SIGNALS}`]);
  });

  it("locks the application row and bounds the deduplication read", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, SEEDED.primaryName);

    expect(fake.modifiers).toEqual([`${APPLICATIONS}:for:update`, `${SIGNALS}:limit:1`]);
  });

  it("writes the kind and the versioned source the table's CHECKs require", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, SEEDED.primaryName);

    const insert = fake.inserts[0];
    expect(insert?.table).toBe(SIGNALS);
    expect(insert?.values["signalKind"]).toBe("ofac_sdn");
    expect(insert?.values["source"]).toBe("ofac_sdn:v1");
    expect(insert?.values["id"]).toBe(SIGNAL);
    expect(insert?.values["applicationId"]).toBe(APPLICATION);
    expect(insert?.values["outcome"]).toBe("match");
    expect(insert?.values["collectedAt"]).toEqual(new Date(NOW));
    expect(insert?.values["expiresAt"]).toEqual(new Date(NOW + TTL_MS));
  });

  it.each(BY_UID)("matches listing %s by its primary name", async (uid, entry) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, entry.primaryName);

    expect(result).toEqual(
      expect.objectContaining({ ok: true, outcome: "match", sdnEntry: entry }),
    );
    expect(payloadOf(fake)["matched_sdn_uid"]).toBe(uid);
  });

  it.each(BY_UID)("matches listing %s by its first alias", async (uid, entry) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, firstAliasOf(entry));

    expect(result).toEqual(
      expect.objectContaining({ ok: true, outcome: "match", sdnEntry: entry }),
    );
    const payload = payloadOf(fake);
    expect(payload["matched_sdn_uid"]).toBe(uid);
    // The row names the listing, not the spelling that found it.
    expect(payload["matched_name"]).toBe(entry.primaryName);
  });

  it("matches through case folding", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.primaryName.toLowerCase());

    expect(result).toEqual(expect.objectContaining({ outcome: "match", sdnEntry: SEEDED }));
  });

  it("matches through punctuation and loose spacing", async () => {
    const fake = fakeTx({ answers: readyAnswers() });
    const spelling = `  "${SEEDED.primaryName.split(" ").join("  ")}" .  `;

    const result = await collect(fake, spelling);

    expect(result).toEqual(expect.objectContaining({ outcome: "match", sdnEntry: SEEDED }));
    expect(payloadOf(fake)["screened_name_normalized"]).toBe(
      normalizeNameForScreening(SEEDED.primaryName),
    );
  });

  it("records no_match for a name the snapshot does not hold", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, UNKNOWN_NAME);

    expect(result).toEqual({
      ok: true,
      signalId: SIGNAL,
      outcome: "no_match",
      sdnEntry: null,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect(payloadOf(fake)).toEqual({
      screened_name_normalized: normalizeNameForScreening(UNKNOWN_NAME),
      snapshot_date: OFAC_SDN_SNAPSHOT_DATE,
      snapshot_entry_count: OFAC_SDN_ENTRY_COUNT,
    });
  });

  it("records no_match for a Cyrillic spelling with no Cyrillic key, the documented limit", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, CYRILLIC_SHORT_NAME);

    expect(result).toEqual(expect.objectContaining({ outcome: "no_match", sdnEntry: null }));
    expect(payloadOf(fake)["screened_name_normalized"]).toBe(
      normalizeNameForScreening(CYRILLIC_SHORT_NAME),
    );
  });

  it("records no_match for a near miss, because screening is exact after normalisation", async () => {
    const nearMiss = `${SEEDED.primaryName}X`;
    expect(OFAC_SDN_INDEX.has(normalizeNameForScreening(nearMiss))).toBe(false);
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, nearMiss);

    expect(result).toEqual(expect.objectContaining({ outcome: "no_match", sdnEntry: null }));
  });
});

describe("the payload a reading leaves behind", () => {
  it("carries exactly the agreed fields on a match", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, SEEDED.primaryName);

    expect(Object.keys(payloadOf(fake)).sort()).toEqual([
      "matched_country",
      "matched_entity_type",
      "matched_name",
      "matched_programs",
      "matched_sdn_uid",
      "screened_name_normalized",
      "snapshot_date",
      "snapshot_entry_count",
    ]);
  });

  it("carries exactly the agreed fields on a no_match", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, UNKNOWN_NAME);

    expect(Object.keys(payloadOf(fake)).sort()).toEqual([
      "screened_name_normalized",
      "snapshot_date",
      "snapshot_entry_count",
    ]);
  });

  it("states the size of the list a no_match was taken against", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, UNKNOWN_NAME);

    expect(payloadOf(fake)["snapshot_entry_count"]).toBe(OFAC_SDN_ENTRIES.length);
  });

  it("copies the programs rather than handing over the snapshot's own array", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, SEEDED.primaryName);

    const programs = payloadOf(fake)["matched_programs"];
    expect(programs).toEqual([...SEEDED.programs]);
    expect(programs).not.toBe(SEEDED.programs);
    expect(Object.isFrozen(programs)).toBe(false);
  });

  it("records the entity type of an organisation listing", async () => {
    const entry = entryOfType("entity");
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, entry.primaryName);

    expect(payloadOf(fake)["matched_entity_type"]).toBe("entity");
  });

  it("records the entity type of a person listing", async () => {
    const entry = entryOfType("individual");
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, entry.primaryName);

    expect(payloadOf(fake)["matched_entity_type"]).toBe("individual");
  });

  it.each(BY_UID)("records listing %s's own country", async (_uid, entry) => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, entry.primaryName);

    expect(payloadOf(fake)["matched_country"]).toBe(entry.country);
  });

  /**
   * `SdnEntry.country` is `string | null` because the Treasury list omits a country for some
   * listings, and all seven in this snapshot state one. The collector copies the field with no
   * conditional, so the `null` spelling has no branch of its own to exercise — the per-listing
   * assertions above cover the line in full. This test records that the gap is in the data and not
   * in the code, so that a later snapshot carrying a country-less listing is not a surprise.
   */
  it("has no country-less listing to exercise, and the copy has no branch", () => {
    expect(OFAC_SDN_ENTRIES.filter((entry) => entry.country === null)).toEqual([]);
  });

  it("holds none of the listing detail a decision does not need", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    await collect(fake, entryOfType("individual").primaryName);

    const keys = Object.keys(payloadOf(fake)).join(" ");
    for (const forbidden of [
      "address",
      "dob",
      "birth",
      "passport",
      "tax",
      "nationality",
      "swift",
    ]) {
      expect(keys).not.toContain(forbidden);
    }
  });
});

describe("inputs the collector refuses before touching the database", () => {
  it.each([
    ["only punctuation", "!!!"],
    ["only whitespace", "   "],
    ["empty", ""],
    ["a single symbol", "—"],
    ["an invisible character alone", "​"],
  ])("refuses a legal name that is %s", async (_label, legalName) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, legalName);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a legal name one character past the column's bound", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, "a".repeat(257));

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("accepts a legal name exactly at the bound", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, "a".repeat(256));

    expect(result).toEqual(expect.objectContaining({ ok: true, outcome: "no_match" }));
  });

  it.each([
    ["no prefix", "AAAAAAAAAAAAAAAAAAAAAA"],
    ["the signal prefix", "sig_AAAAAAAAAAAAAAAAAAAAAA"],
    ["too short", "app_AAAAAAAAAAAAAAAAAAAAA"],
    ["too long", "app_AAAAAAAAAAAAAAAAAAAAAAA"],
    ["a character outside the alphabet", "app_AAAAAAAAAAAAAAAAAAAAA!"],
  ])("refuses an application id with %s", async (_label, applicationId) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.primaryName, applicationId);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  /**
   * No assertion is needed to pass this: `CollectOfacSdnInput` is a structural type, and excess
   * property checking only applies to a fresh object literal, so a caller holding a wider object
   * compiles. That is exactly the mistake `strictObject` is there to catch at runtime — the extra
   * field is something the caller believed would be recorded.
   */
  it("refuses a field it does not read, rather than ignoring it", async () => {
    const fake = fakeTx({ answers: readyAnswers() });
    const input = { applicationId: APPLICATION, legalName: SEEDED.primaryName, country: "RU" };

    const result = await collector().collect(fake.tx, input);

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it.each([
    ["zero", 0],
    ["negative", -1],
    ["fractional", 1.5],
    ["not a number", Number.NaN],
    ["beyond the date range", 8_640_000_000_000_001],
  ])("refuses a %s signal lifetime without touching the database", async (_label, signalTtlMs) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collector({ signalTtlMs }).collect(fake.tx, {
      applicationId: APPLICATION,
      legalName: SEEDED.primaryName,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toEqual([]);
  });
});

describe("the application the reading is about", () => {
  it("refuses when there is no such application, after one read", async () => {
    const fake = fakeTx({ answers: [answer(tenantApplications, [])] });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "application_not_found" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`]);
    expect(fake.inserts).toEqual([]);
  });

  it.each([["submitted"], ["decided"], ["provisioned"], ["archived"]])(
    "refuses an application in %s",
    async (state) => {
      const fake = fakeTx({ answers: [answer(tenantApplications, [{ state }])] });

      const result = await collect(fake, SEEDED.primaryName);

      expect(result).toEqual({ ok: false, code: "application_not_collecting" });
      expect(fake.log).toEqual([`select:${APPLICATIONS}`]);
      expect(fake.inserts).toEqual([]);
    },
  );

  it("refuses when a reading of this kind is already active, after two reads", async () => {
    const fake = fakeTx({
      answers: [
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: SIGNAL }]),
      ],
    });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`]);
    expect(fake.inserts).toEqual([]);
  });
});

describe("failures on the way to the row", () => {
  it("reads a lost race as already_active and says nothing to stderr", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: sqlError("23505"),
    });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(stderr()).toEqual([]);
  });

  it("reads any other database fault as unavailable and writes one line to stderr", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: sqlError("08006"),
    });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toEqual([
      `${JSON.stringify({ ofac_sdn_collector_unavailable: true, sqlstate: "08006" })}\n`,
    ]);
  });

  it("names a null SQLSTATE when the failure carries none", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: new Error("something went wrong"),
    });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toEqual([
      `${JSON.stringify({ ofac_sdn_collector_unavailable: true, sqlstate: null })}\n`,
    ]);
  });

  it("says nothing about the statement or its parameters", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `insert:${SIGNALS}`,
      error: sqlError("23514"),
    });

    await collect(fake, SEEDED.primaryName);

    const written = stderr().join("");
    expect(written).not.toContain(SEEDED.primaryName);
    expect(written).not.toContain(APPLICATION);
    expect(written).not.toContain("insert");
  });

  it("reads a failed application read as unavailable", async () => {
    const stderr = captureStderr();
    const fake = fakeTx({
      answers: readyAnswers(),
      failAt: `select:${APPLICATIONS}`,
      error: sqlError("57014"),
    });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toHaveLength(1);
  });

  it.each([
    ["not a number at all", Number.NaN],
    ["infinite", Number.POSITIVE_INFINITY],
    ["a fraction of a millisecond", NOW + 0.5],
  ])("refuses a clock that reports %s, and inserts nothing", async (_label, reported) => {
    const fake = fakeTx({ answers: readyAnswers() });
    const lying = Object.assign(new Date(NOW), { getTime: () => reported });

    const result = await collector({ clock: () => lying }).collect(fake.tx, {
      applicationId: APPLICATION,
      legalName: SEEDED.primaryName,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`]);
  });

  it.each([
    ["is empty", ""],
    ["has no prefix", "BBBBBBBBBBBBBBBBBBBBBB"],
    ["is too short", "sig_BBBBBBBBBBBBBBBBBBBBB"],
    ["carries a character outside the alphabet", "sig_BBBBBBBBBBBBBBBBBBBBB!"],
  ])("refuses an id source whose value %s, and inserts nothing", async (_label, id) => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collector({ idSource: () => id }).collect(fake.tx, {
      applicationId: APPLICATION,
      legalName: SEEDED.primaryName,
    });

    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
  });
});

describe("the shape of what the collector hands back", () => {
  it("freezes its result", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.primaryName);

    expect(Object.isFrozen(result)).toBe(true);
  });

  it("hands back the frozen listing out of the snapshot, not a copy of it", async () => {
    const fake = fakeTx({ answers: readyAnswers() });

    const result = await collect(fake, SEEDED.primaryName);

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.sdnEntry).toBe(SEEDED);
      expect(Object.isFrozen(result.sdnEntry)).toBe(true);
    }
  });

  it("freezes its refusals, and gives the same object each time", async () => {
    const first = await collect(
      fakeTx({ answers: [answer(tenantApplications, [])] }),
      SEEDED.primaryName,
    );
    const second = await collect(
      fakeTx({ answers: [answer(tenantApplications, [])] }),
      SEEDED.primaryName,
    );

    expect(Object.isFrozen(first)).toBe(true);
    expect(first).toBe(second);
  });

  it("is deterministic: one clock and one id source give one reading twice", async () => {
    const first = fakeTx({ answers: readyAnswers() });
    const second = fakeTx({ answers: readyAnswers() });

    const a = await collect(first, SEEDED.primaryName);
    const b = await collect(second, SEEDED.primaryName);

    expect(a).toEqual(b);
    expect(JSON.stringify(first.inserts)).toBe(JSON.stringify(second.inserts));
  });

  it("is frozen as a collector, with one method", () => {
    const made = collector();
    expect(Object.isFrozen(made)).toBe(true);
    expect(Object.keys(made)).toEqual(["collect"]);
  });

  it("does not reach for a transaction of its own", async () => {
    const fake = fakeTx({ answers: readyAnswers() });
    const tx: DatabaseTransaction = fake.tx;

    await collect(fake, SEEDED.primaryName);

    expect(Object.getOwnPropertyDescriptor(tx, "transaction")).toBeUndefined();
    expect(fake.log.filter((entry) => entry.startsWith("insert:"))).toHaveLength(1);
  });
});
