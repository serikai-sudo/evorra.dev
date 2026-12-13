import { fileURLToPath } from "node:url";

import {
  createDatabase,
  readDatabaseEnv,
  tenantApplications,
  tenantApplicationSignals,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, isNull, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createKzBvuRegistryCollector } from "./kz-bvu-registry";
import { KZ_BVU_REGISTRY, KZ_BVU_SNAPSHOT_DATE, type KzBank } from "./kz-bvu-registry-data";
import type { CollectKzBvuRegistryResult } from "./types";

/**
 * The collector against a real PostgreSQL, with the real migrations applied.
 *
 * The unit suite proves the order of the decisions; this one proves the row. Everything the table
 * itself has a say in lives here and only here: that the partial unique index — not the
 * deduplication read — is what makes a second active reading impossible, that a superseded reading
 * frees the kind for the next one, that `collected_at` survives the millisecond CHECK, and that the
 * payload comes back out of jsonb as the same object that went in.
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

/** The first seeded bank, read from the data rather than restated. */
function firstSeededBank(): KzBank {
  const first = [...KZ_BVU_REGISTRY.values()][0];
  if (first === undefined) {
    throw new Error("the seeded registry is empty");
  }
  return first;
}

const SEEDED = firstSeededBank();

/** Twelve digits that no Kazakh BIN starts with; the premise is asserted in the no_match case. */
const UNKNOWN_BIN = "000000000000";

const NOW = Date.UTC(2027, 0, 1, 0, 0, 0, 123);
const TTL_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * Modelled on `packages/audit/src/test-database.ts`, which is not exported from that package.
 * One difference on purpose: it does not read the repository-root `.env`. The guard on this suite
 * is `DATABASE_URL` in the environment, and a helper that loaded a file behind that guard's back
 * would make the guard say something untrue.
 */
const MIGRATIONS_FOLDER = fileURLToPath(new URL("../../db/migrations", import.meta.url));

type TestDatabase = {
  readonly db: Database;
  run(statement: string): Promise<{ readonly rowCount: number | null; readonly rows: unknown[] }>;
  dispose(): Promise<void>;
};

let createdDatabases = 0;

function serverUrl(): string {
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

async function createAdmissionTestDatabase(label: string): Promise<TestDatabase> {
  createdDatabases += 1;
  const suffix = `${String(process.pid)}_${String(createdDatabases)}`;
  const name = `admission_it_${label.replaceAll(/[^a-z0-9]/g, "_")}_${suffix}`;
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  const handle = createDatabase(url.toString());
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS_FOLDER,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  return {
    db: handle.db,
    run: async (statement) => {
      const result = await handle.db.execute(sql.raw(statement));
      return { rowCount: result.rowCount, rows: result.rows };
    },
    dispose: async () => {
      await handle.close();
      await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    },
  };
}

/**
 * One field off a failed query, found through the wrapper.
 *
 * `DrizzleQueryError` puts the statement and its bound parameters in its own message and keeps the
 * driver's error as its `cause`, which is where the SQLSTATE and the violated constraint live — the
 * reason `sqlStateOf` in the collector walks the chain rather than reading `message`.
 */
function driverField(error: unknown, field: string): unknown {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const value: unknown = Object.getOwnPropertyDescriptor(current, field)?.value;
    if (value !== undefined) {
      return value;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}

function applicationId(tag: string): string {
  return `app_${tag.padEnd(22, "A").slice(0, 22)}`;
}

function signalId(tag: string): string {
  return `sig_${tag.padEnd(22, "A").slice(0, 22)}`;
}

function collector(overrides: { readonly clock?: () => Date; readonly idSource?: () => string }) {
  return createKzBvuRegistryCollector({
    clock: overrides.clock ?? (() => new Date(NOW)),
    idSource: overrides.idSource ?? (() => signalId("ONE")),
    signalTtlMs: TTL_MS,
  });
}

describe.skipIf(process.env["DATABASE_URL"] === undefined)(
  "kz_bvu_registry on live Postgres",
  () => {
    let database: TestDatabase;

    beforeAll(async () => {
      database = await createAdmissionTestDatabase("kz_bvu");
    }, 120_000);

    afterAll(async () => {
      await database.dispose();
    }, 60_000);

    /** One applicant per application: `tenant_applications_active_applicant_key` is partial on state. */
    async function seedApplication(tag: string, state: string): Promise<string> {
      const id = applicationId(tag);
      const decided = state === "decided";
      await database.db.insert(tenantApplications).values({
        id,
        applicantSub: `${tag.toLowerCase()}@applicant.example`,
        orgLegalName: "Applicant LLP",
        orgCountry: "KZ",
        orgIdentifierType: "kz_bin",
        orgIdentifierValue: SEEDED.bin,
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
      bin: string,
      overrides: { readonly clock?: () => Date; readonly idSource?: () => string } = {},
    ): Promise<CollectKzBvuRegistryResult> {
      return database.db.transaction(async (tx: DatabaseTransaction) =>
        collector(overrides).collect(tx, { applicationId: id, bin }),
      );
    }

    it("writes a match row the table accepts, with the payload it was given", async () => {
      const id = await seedApplication("MATCH", "collecting");

      const result = await collect(id, SEEDED.bin, { idSource: () => signalId("MATCH") });

      expect(result).toEqual({
        ok: true,
        signalId: signalId("MATCH"),
        outcome: "match",
        bankName: SEEDED.name,
        collectedAt: new Date(NOW),
        expiresAt: new Date(NOW + TTL_MS),
      });
      const rows = await database.db
        .select()
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      expect(rows).toHaveLength(1);
      const row = rows[0];
      expect(row?.signalKind).toBe("kz_bvu_registry");
      expect(row?.outcome).toBe("match");
      expect(row?.source).toBe("kz_bvu_registry:v1");
      expect(row?.supersededAt).toBeNull();
      expect(row?.collectedAt).toEqual(new Date(NOW));
      expect(row?.expiresAt).toEqual(new Date(NOW + TTL_MS));
      expect(row?.payload).toEqual({
        matched_name: SEEDED.name,
        matched_bin: SEEDED.bin,
        snapshot_date: KZ_BVU_SNAPSHOT_DATE,
      });
    });

    it("writes a no_match row that names only the snapshot", async () => {
      expect(KZ_BVU_REGISTRY.has(UNKNOWN_BIN)).toBe(false);
      const id = await seedApplication("NOMATCH", "collecting");

      const result = await collect(id, UNKNOWN_BIN, { idSource: () => signalId("NOMATCH") });

      expect(result.ok).toBe(true);
      if (!result.ok) {
        throw new Error("expected a reading");
      }
      expect(result.outcome).toBe("no_match");
      expect(result.bankName).toBeNull();
      const rows = await database.db
        .select({ payload: tenantApplicationSignals.payload })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      expect(rows[0]?.payload).toEqual({ snapshot_date: KZ_BVU_SNAPSHOT_DATE });
    });

    it("refuses a second reading while the first is active, and leaves one row", async () => {
      const id = await seedApplication("SECOND", "collecting");
      await collect(id, SEEDED.bin, { idSource: () => signalId("SECONDONE") });

      const again = await collect(id, SEEDED.bin, { idSource: () => signalId("SECONDTWO") });

      expect(again).toEqual({ ok: false, code: "already_active" });
      const rows = await database.db
        .select({ id: tenantApplicationSignals.id })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      expect(rows).toEqual([{ id: signalId("SECONDONE") }]);
    });

    /**
     * The partial unique index, not the deduplication read, is what refuses the second reading. The
     * read is skipped here — the row is inserted straight past it — so what answers is the database.
     */
    it("is refused by the index even when the deduplication read is bypassed", async () => {
      const id = await seedApplication("RACE", "collecting");
      await collect(id, SEEDED.bin, { idSource: () => signalId("RACEONE") });

      const refusal = await database.db
        .insert(tenantApplicationSignals)
        .values({
          id: signalId("RACETWO"),
          applicationId: id,
          signalKind: "kz_bvu_registry",
          outcome: "no_match",
          payload: { snapshot_date: KZ_BVU_SNAPSHOT_DATE },
          source: "kz_bvu_registry:v1",
          collectedAt: new Date(NOW),
          expiresAt: new Date(NOW + TTL_MS),
        })
        .then(
          () => undefined,
          (error: unknown) => error,
        );

      expect(refusal).toBeDefined();
      expect(driverField(refusal, "code")).toBe("23505");
      expect(driverField(refusal, "constraint")).toBe("tenant_application_signals_active_kind_key");
    });

    it("accepts the next reading once the first has been superseded", async () => {
      const id = await seedApplication("SUPERSEDE", "collecting");
      await collect(id, SEEDED.bin, { idSource: () => signalId("SUPERONE") });

      await database.db
        .update(tenantApplicationSignals)
        .set({ supersededAt: new Date(NOW + 1000) })
        .where(
          and(
            eq(tenantApplicationSignals.applicationId, id),
            isNull(tenantApplicationSignals.supersededAt),
          ),
        );
      const second = await collect(id, UNKNOWN_BIN, { idSource: () => signalId("SUPERTWO") });

      expect(second.ok).toBe(true);
      const rows = await database.db
        .select({ id: tenantApplicationSignals.id, outcome: tenantApplicationSignals.outcome })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id))
        .orderBy(tenantApplicationSignals.id);
      expect(rows).toEqual([
        { id: signalId("SUPERONE"), outcome: "match" },
        { id: signalId("SUPERTWO"), outcome: "no_match" },
      ]);
    });

    it("refuses an application that has already been decided", async () => {
      const id = await seedApplication("DECIDED", "decided");

      const result = await collect(id, SEEDED.bin, { idSource: () => signalId("DECIDED") });

      expect(result).toEqual({ ok: false, code: "application_not_collecting" });
      const rows = await database.db
        .select({ id: tenantApplicationSignals.id })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      expect(rows).toEqual([]);
    });

    it("refuses an application the table does not hold", async () => {
      const result = await collect(applicationId("MISSING"), SEEDED.bin);

      expect(result).toEqual({ ok: false, code: "application_not_found" });
    });

    /**
     * `tenant_application_signals_collected_at_ms` refuses anything finer than a millisecond. A
     * clock built from a sub-millisecond instant satisfies it because `Date` truncates on
     * construction, not because the collector rounds — see the clock notes in the collector. What
     * this proves is the end of that reasoning: the value PostgreSQL stores is whole.
     */
    it("stores a sub-millisecond clock at millisecond precision", async () => {
      const id = await seedApplication("PRECISION", "collecting");

      const result = await collect(id, SEEDED.bin, {
        clock: () => new Date(NOW + 0.456),
        idSource: () => signalId("PRECISION"),
      });

      expect(result.ok).toBe(true);
      const probe = await database.run(
        `select collected_at = date_trunc('milliseconds', collected_at) as whole,
              extract(milliseconds from collected_at) as ms
         from tenant_application_signals where id = '${signalId("PRECISION")}'`,
      );
      expect(probe.rows[0]).toMatchObject({ whole: true });
    });

    it("leaves nothing behind when the caller rolls its transaction back", async () => {
      const id = await seedApplication("ROLLBACK", "collecting");

      await expect(
        database.db.transaction(async (tx: DatabaseTransaction) => {
          const written = await collector({ idSource: () => signalId("ROLLBACK") }).collect(tx, {
            applicationId: id,
            bin: SEEDED.bin,
          });
          expect(written.ok).toBe(true);
          throw new Error("the caller changed its mind");
        }),
      ).rejects.toThrow("the caller changed its mind");

      const rows = await database.db
        .select({ id: tenantApplicationSignals.id })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      expect(rows).toEqual([]);
    });

    it("writes no audit event: a lookup is not an act of governance", async () => {
      const id = await seedApplication("AUDIT", "collecting");

      await collect(id, SEEDED.bin, { idSource: () => signalId("AUDIT") });

      const events = await database.run("select count(*)::int as n from audit_events");
      expect(events.rows[0]).toEqual({ n: 0 });
    });
  },
);
