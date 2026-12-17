import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createEmailDomainCollector } from "./email-domain";
import {
  DISPOSABLE_COUNT,
  EMAIL_DOMAIN_SNAPSHOT_DATE,
  FREE_WEBMAIL_COUNT,
} from "./email-domain-data";
import {
  applicationId,
  createAdmissionTestDatabase,
  driverField,
  signalId,
  type TestDatabase,
} from "./test-support";
import type { CollectEmailDomainResult } from "./types";

/**
 * The collector against a real PostgreSQL, with the real migrations applied — 0017 among them.
 *
 * The unit suite proves the order of the decisions; this one proves the row, and the one thing only
 * the database can say: that `email_domain` is a kind it knows, that the three classifications are
 * outcomes it accepts for that kind, and that `tenant_application_signals_outcome_matches_kind`
 * refuses each vocabulary on the other side.
 *
 * Skipped without `DATABASE_URL`, and therefore skipped in the gate, as the other integration
 * suites of this package are. The role needs CREATEDB.
 */

const NOW = Date.UTC(2027, 0, 1, 0, 0, 0, 123);

/** 30 days, the lifetime this source's doc comment recommends. */
const TTL_MS = 30 * 24 * 60 * 60 * 1000;

describe.skipIf(process.env["DATABASE_URL"] === undefined)("email_domain on live Postgres", () => {
  let database: TestDatabase;

  beforeAll(async () => {
    database = await createAdmissionTestDatabase("email_domain");
  }, 120_000);

  afterAll(async () => {
    await database.dispose();
  }, 60_000);

  async function seedApplication(tag: string, applicantSub: string): Promise<string> {
    const id = applicationId(tag);
    await database.db.insert(tenantApplications).values({
      id,
      applicantSub,
      orgLegalName: "Acme Bank JSC",
      orgCountry: "KZ",
      orgIdentifierType: "kz_bin",
      orgIdentifierValue: "971240001315",
      requestedWorkspaceSlug: `applicant-${tag.toLowerCase()}`,
      state: "collecting",
      expiresAt: new Date(NOW + TTL_MS),
    });
    return id;
  }

  async function collect(id: string, applicantSub: string, tag: string) {
    return database.db.transaction(
      async (tx: DatabaseTransaction): Promise<CollectEmailDomainResult> =>
        createEmailDomainCollector({
          clock: () => new Date(NOW),
          idSource: () => signalId(tag),
          signalTtlMs: TTL_MS,
        }).collect(tx, { applicationId: id, applicantSub }),
    );
  }

  async function signalsOf(id: string) {
    return database.db
      .select()
      .from(tenantApplicationSignals)
      .where(eq(tenantApplicationSignals.applicationId, id));
  }

  it.each([
    ["CORP", "treasury@acme-bank.kz", "corporate", "acme-bank.kz"],
    ["FREE", "treasury@gmail.com", "free_webmail", "gmail.com"],
    ["TRASH", "treasury@mailinator.com", "disposable", "mailinator.com"],
  ])(
    "writes a %s row the table accepts, with the payload it was given",
    async (tag, address, outcome, domain) => {
      const id = await seedApplication(tag, address);

      const result = await collect(id, address, tag);

      expect(result).toEqual({
        ok: true,
        signalId: signalId(tag),
        outcome,
        screenedDomain: domain,
        collectedAt: new Date(NOW),
        expiresAt: new Date(NOW + TTL_MS),
      });
      const rows = await signalsOf(id);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        signalKind: "email_domain",
        outcome,
        source: "email_domain:v1",
        supersededAt: null,
        collectedAt: new Date(NOW),
        expiresAt: new Date(NOW + TTL_MS),
        payload: {
          screened_domain: domain,
          snapshot_date: EMAIL_DOMAIN_SNAPSHOT_DATE,
          free_webmail_count: FREE_WEBMAIL_COUNT,
          disposable_count: DISPOSABLE_COUNT,
        },
      });
    },
  );

  it("refuses a second active reading through the partial unique index", async () => {
    const id = await seedApplication("TWICE", "treasury@twice.example");
    expect(await collect(id, "treasury@twice.example", "TWICEONE")).toMatchObject({ ok: true });

    expect(await collect(id, "treasury@twice.example", "TWICETWO")).toEqual({
      ok: false,
      code: "already_active",
    });
    expect(await signalsOf(id)).toHaveLength(1);
  });

  /**
   * Straight INSERTs, past the collector, because the collector never writes these rows: the
   * database is the only thing that refuses them, and this is where that is shown.
   */
  it.each([
    ["BADONE", "email_domain", "match", "tenant_application_signals_outcome_matches_kind"],
    ["BADTWO", "email_domain", "no_match", "tenant_application_signals_outcome_matches_kind"],
    ["BADTHREE", "kz_bvu_registry", "corporate", "tenant_application_signals_outcome_matches_kind"],
    ["BADFOUR", "ofac_sdn", "disposable", "tenant_application_signals_outcome_matches_kind"],
    ["BADFIVE", "email_domain", "maybe", "tenant_application_signals_outcome_known"],
    ["BADSIX", "email_mxx", "match", "tenant_application_signals_signal_kind_known"],
  ])("refuses (%s) kind %s with outcome %s", async (tag, kind, outcome, constraint) => {
    const id = await seedApplication(tag, `${tag.toLowerCase()}@x.example`);
    let caught: unknown;
    try {
      await database.db.insert(tenantApplicationSignals).values({
        id: signalId(tag),
        applicationId: id,
        signalKind: kind,
        outcome,
        payload: {},
        source: "email_domain:v1",
        collectedAt: new Date(NOW),
        expiresAt: new Date(NOW + TTL_MS),
      });
    } catch (error) {
      caught = error;
    }
    expect(driverField(caught, "code")).toBe("23514");
    expect(driverField(caught, "constraint")).toBe(constraint);
    expect(await signalsOf(id)).toEqual([]);
  });

  it.each([
    ["SHAREDONE", "inconclusive"],
    ["SHAREDTWO", "error"],
  ])("accepts (%s) the shared failure outcome %s for email_domain", async (tag, outcome) => {
    const id = await seedApplication(tag, `${tag.toLowerCase()}@shared.example`);
    await database.db.insert(tenantApplicationSignals).values({
      id: signalId(tag),
      applicationId: id,
      signalKind: "email_domain",
      outcome,
      payload: {},
      source: "email_domain:v1",
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect((await signalsOf(id)).map((row) => row.outcome)).toEqual([outcome]);
  });
});
