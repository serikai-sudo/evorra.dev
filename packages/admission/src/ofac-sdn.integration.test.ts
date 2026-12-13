import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, isNull } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { normalizeNameForScreening } from "./name-normalization";
import { OFAC_SDN_ENTRIES, OFAC_SDN_ENTRY_COUNT, OFAC_SDN_SNAPSHOT_DATE } from "./ofac-sdn-data";
import { createOfacSdnCollector } from "./ofac-sdn";
import {
  applicationId,
  createAdmissionTestDatabase,
  driverField,
  signalId,
  type TestDatabase,
} from "./test-support";
import type { CollectOfacSdnResult, SdnEntry } from "./types";

/**
 * The collector against a real PostgreSQL, with the real migrations applied.
 *
 * The unit suite proves the order of the decisions; this one proves the row. Everything the table
 * itself has a say in lives here and only here: that the partial unique index — not the
 * deduplication read — is what makes a second active reading impossible, that a superseded reading
 * frees the kind for the next one, that `tenant_application_signals_source_format` accepts
 * `ofac_sdn:v1`, and that the payload comes back out of jsonb as the same mapping that went in.
 *
 * Skipped without `DATABASE_URL`, and skipped in the gate by construction: turbo's `test` task
 * declares no `env` and no `passThroughEnv`, and Turborepo 2 is strict, so the variable does not
 * reach `pnpm -w test`. Run it deliberately:
 *
 *   DATABASE_URL=postgres://user@127.0.0.1:5432/postgres pnpm --filter @mcpshield/admission test
 *
 * The role needs CREATEDB: each run gets a throwaway database and drops it afterwards, because the
 * signal table is append-only and a leftover row would decide the next run's `already_active`.
 */

function entryAt(position: number): SdnEntry {
  const entry = OFAC_SDN_ENTRIES[position];
  if (entry === undefined) {
    throw new Error(`the snapshot has no entry at ${String(position)}`);
  }
  return entry;
}

function entryOfCountry(country: string): SdnEntry {
  const entry = OFAC_SDN_ENTRIES.find((candidate) => candidate.country === country);
  if (entry === undefined) {
    throw new Error(`the snapshot has no ${country} listing`);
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

const SEEDED = entryAt(0);

/** The one Kazakhstan listing: a bank an applicant of this deployment could plausibly be. */
const KAZAKH = entryOfCountry("KZ");

/** A company on no sanctions list. The unit suite asserts the premise against the index. */
const UNKNOWN_NAME = "Qarmet Steel Plant";

/** A Cyrillic spelling with no Cyrillic key of its own. */
const CYRILLIC_SHORT_NAME = "Сбербанк";

const NOW = Date.UTC(2027, 0, 1, 0, 0, 0, 123);

/** 24 hours, the lifetime this source's doc comment recommends. */
const TTL_MS = 24 * 60 * 60 * 1000;

function collector(overrides: { readonly clock?: () => Date; readonly idSource?: () => string }) {
  return createOfacSdnCollector({
    clock: overrides.clock ?? (() => new Date(NOW)),
    idSource: overrides.idSource ?? (() => signalId("ONE")),
    signalTtlMs: TTL_MS,
  });
}

describe.skipIf(process.env["DATABASE_URL"] === undefined)("ofac_sdn on live Postgres", () => {
  let database: TestDatabase;

  beforeAll(async () => {
    database = await createAdmissionTestDatabase("ofac_sdn");
  }, 120_000);

  afterAll(async () => {
    await database.dispose();
  }, 60_000);

  /**
   * One applicant per application: `tenant_applications_active_applicant_key` is partial on state,
   * so two live applications must not share an address.
   */
  async function seedApplication(tag: string, state: string, legalName: string): Promise<string> {
    const id = applicationId(tag);
    const decided = state === "decided";
    await database.db.insert(tenantApplications).values({
      id,
      applicantSub: `${tag.toLowerCase()}@applicant.example`,
      orgLegalName: legalName,
      orgCountry: "KZ",
      orgIdentifierType: "kz_bin",
      orgIdentifierValue: "971240001315",
      requestedWorkspaceSlug: `applicant-${tag.toLowerCase()}`,
      state,
      decisionOutcome: decided ? "manual_decline" : null,
      decidedAt: decided ? new Date(NOW) : null,
      expiresAt: new Date(NOW + TTL_MS),
    });
    return id;
  }

  async function collect(
    id: string,
    legalName: string,
    overrides: { readonly clock?: () => Date; readonly idSource?: () => string } = {},
  ): Promise<CollectOfacSdnResult> {
    return database.db.transaction(async (tx: DatabaseTransaction) =>
      collector(overrides).collect(tx, { applicationId: id, legalName }),
    );
  }

  async function signalsOf(id: string) {
    return database.db
      .select()
      .from(tenantApplicationSignals)
      .where(eq(tenantApplicationSignals.applicationId, id));
  }

  it("writes a match row the table accepts, with the payload it was given", async () => {
    const id = await seedApplication("MATCH", "collecting", SEEDED.primaryName);

    const result = await collect(id, SEEDED.primaryName, { idSource: () => signalId("MATCH") });

    expect(result).toEqual({
      ok: true,
      signalId: signalId("MATCH"),
      outcome: "match",
      sdnEntry: SEEDED,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    const rows = await signalsOf(id);
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row?.signalKind).toBe("ofac_sdn");
    expect(row?.outcome).toBe("match");
    expect(row?.source).toBe("ofac_sdn:v1");
    expect(row?.supersededAt).toBeNull();
    expect(row?.collectedAt).toEqual(new Date(NOW));
    expect(row?.expiresAt).toEqual(new Date(NOW + TTL_MS));
    expect(row?.payload).toEqual({
      matched_sdn_uid: SEEDED.sdnUid,
      matched_name: SEEDED.primaryName,
      matched_entity_type: SEEDED.entityType,
      matched_programs: [...SEEDED.programs],
      matched_country: SEEDED.country,
      screened_name_normalized: normalizeNameForScreening(SEEDED.primaryName),
      snapshot_date: OFAC_SDN_SNAPSHOT_DATE,
      snapshot_entry_count: OFAC_SDN_ENTRY_COUNT,
    });
  });

  it("writes a no_match row that names the key it looked up and the list it used", async () => {
    const id = await seedApplication("NOMATCH", "collecting", UNKNOWN_NAME);

    const result = await collect(id, UNKNOWN_NAME, { idSource: () => signalId("NOMATCH") });

    expect(result).toEqual(
      expect.objectContaining({ ok: true, outcome: "no_match", sdnEntry: null }),
    );
    const rows = await signalsOf(id);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.outcome).toBe("no_match");
    expect(rows[0]?.payload).toEqual({
      screened_name_normalized: normalizeNameForScreening(UNKNOWN_NAME),
      snapshot_date: OFAC_SDN_SNAPSHOT_DATE,
      snapshot_entry_count: OFAC_SDN_ENTRY_COUNT,
    });
  });

  it("records the listing, not the spelling, when an alias matched", async () => {
    const alias = firstAliasOf(SEEDED);
    const id = await seedApplication("ALIAS", "collecting", alias);

    const result = await collect(id, alias, { idSource: () => signalId("ALIAS") });

    expect(result).toEqual(expect.objectContaining({ outcome: "match", sdnEntry: SEEDED }));
    const rows = await signalsOf(id);
    expect(rows[0]?.payload).toEqual(
      expect.objectContaining({
        matched_sdn_uid: SEEDED.sdnUid,
        matched_name: SEEDED.primaryName,
        screened_name_normalized: normalizeNameForScreening(alias),
      }),
    );
  });

  it("screens a Kazakhstan applicant against the Kazakhstan listing", async () => {
    const id = await seedApplication("KAZAKH", "collecting", KAZAKH.primaryName);

    const result = await collect(id, KAZAKH.primaryName, { idSource: () => signalId("KAZAKH") });

    expect(result).toEqual(expect.objectContaining({ outcome: "match", sdnEntry: KAZAKH }));
    const rows = await signalsOf(id);
    expect(rows[0]?.payload).toEqual(
      expect.objectContaining({ matched_sdn_uid: KAZAKH.sdnUid, matched_country: "KZ" }),
    );
  });

  it("misses a Cyrillic spelling with no Cyrillic key, the documented limit", async () => {
    const id = await seedApplication("CYRIL", "collecting", CYRILLIC_SHORT_NAME);

    const result = await collect(id, CYRILLIC_SHORT_NAME, { idSource: () => signalId("CYRIL") });

    expect(result).toEqual(expect.objectContaining({ outcome: "no_match", sdnEntry: null }));
    const rows = await signalsOf(id);
    expect(rows[0]?.payload).toEqual(
      expect.objectContaining({
        screened_name_normalized: normalizeNameForScreening(CYRILLIC_SHORT_NAME),
      }),
    );
  });

  it("lets the partial unique index, not the deduplication read, forbid a second active reading", async () => {
    const id = await seedApplication("DEDUP", "collecting", SEEDED.primaryName);
    await collect(id, SEEDED.primaryName, { idSource: () => signalId("DEDUPA") });

    const second = await collect(id, SEEDED.primaryName, { idSource: () => signalId("DEDUPB") });
    expect(second).toEqual({ ok: false, code: "already_active" });

    // What the collector swallowed as `already_active`: the index itself, reached directly.
    const direct = await database.db
      .insert(tenantApplicationSignals)
      .values({
        id: signalId("DEDUPC"),
        applicationId: id,
        signalKind: "ofac_sdn",
        outcome: "no_match",
        payload: { snapshot_date: OFAC_SDN_SNAPSHOT_DATE },
        source: "ofac_sdn:v1",
        collectedAt: new Date(NOW),
        expiresAt: new Date(NOW + TTL_MS),
      })
      .then(
        () => undefined,
        (error: unknown) => error,
      );
    expect(driverField(direct, "code")).toBe("23505");
    expect(driverField(direct, "constraint")).toBe("tenant_application_signals_active_kind_key");

    expect(await signalsOf(id)).toHaveLength(1);
  });

  it("accepts the next reading once the previous one is superseded", async () => {
    const id = await seedApplication("SUPER", "collecting", SEEDED.primaryName);
    await collect(id, SEEDED.primaryName, { idSource: () => signalId("SUPERA") });

    await database.db
      .update(tenantApplicationSignals)
      .set({ supersededAt: new Date(NOW + 1000) })
      .where(
        and(
          eq(tenantApplicationSignals.applicationId, id),
          isNull(tenantApplicationSignals.supersededAt),
        ),
      );

    const again = await collect(id, UNKNOWN_NAME, { idSource: () => signalId("SUPERB") });

    expect(again).toEqual(expect.objectContaining({ ok: true, outcome: "no_match" }));
    const rows = await signalsOf(id);
    expect(rows).toHaveLength(2);
    expect(rows.filter((row) => row.supersededAt === null)).toHaveLength(1);
  });

  it("refuses an application that is no longer collecting, and writes nothing", async () => {
    const id = await seedApplication("DECIDED", "decided", SEEDED.primaryName);

    const result = await collect(id, SEEDED.primaryName, { idSource: () => signalId("DECIDED") });

    expect(result).toEqual({ ok: false, code: "application_not_collecting" });
    expect(await signalsOf(id)).toEqual([]);
  });

  it("refuses an application that does not exist, and writes nothing", async () => {
    const id = applicationId("GHOST");

    const result = await collect(id, SEEDED.primaryName, { idSource: () => signalId("GHOST") });

    expect(result).toEqual({ ok: false, code: "application_not_found" });
    expect(await signalsOf(id)).toEqual([]);
  });

  it("refuses an input that normalises to nothing, before the application is read", async () => {
    const id = await seedApplication("PUNCT", "collecting", SEEDED.primaryName);

    const result = await collect(id, "!!!", { idSource: () => signalId("PUNCT") });

    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(await signalsOf(id)).toEqual([]);
  });

  it("stores the versioned source the format CHECK pins", async () => {
    const id = await seedApplication("SOURCE", "collecting", SEEDED.primaryName);
    await collect(id, SEEDED.primaryName, { idSource: () => signalId("SOURCE") });

    const read = await database.run(
      `select source, signal_kind from tenant_application_signals where application_id = '${id}'`,
    );

    expect(read.rows).toEqual([{ source: "ofac_sdn:v1", signal_kind: "ofac_sdn" }]);
  });

  it("keeps both collectors' readings side by side on one application", async () => {
    const id = await seedApplication("BOTH", "collecting", SEEDED.primaryName);
    await collect(id, SEEDED.primaryName, { idSource: () => signalId("BOTHOF") });

    await database.db.insert(tenantApplicationSignals).values({
      id: signalId("BOTHKZ"),
      applicationId: id,
      signalKind: "kz_bvu_registry",
      outcome: "match",
      payload: { snapshot_date: "2026-12-12" },
      source: "kz_bvu_registry:v1",
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });

    const rows = await signalsOf(id);
    expect(rows).toHaveLength(2);
    expect(rows.map((row) => row.signalKind).sort()).toEqual(["kz_bvu_registry", "ofac_sdn"]);
    expect(rows.filter((row) => row.supersededAt === null)).toHaveLength(2);
  });
});
