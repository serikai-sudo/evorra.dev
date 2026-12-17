import { tenantApplications, tenantApplicationSignals } from "@mcpshield/db";
import {
  ADMISSION_EXAMPLE_POLICY,
  createPolicyEngine,
  type PolicyEngine,
} from "@mcpshield/policy-engine";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createAdmissionOrchestrator } from "./orchestrator";
import {
  applicationId,
  createAdmissionTestDatabase,
  signalId,
  type TestDatabase,
} from "./test-support";
import type { AdmissionOrchestrator, OrchestrateResult } from "./types";

/**
 * The whole admission path on a real PostgreSQL with the real migrations and the real Cedar engine:
 * an application row in, three signal rows and a decision out — or three signal rows and no
 * decision.
 *
 * Skipped without `DATABASE_URL`, and therefore skipped in the gate (turbo's `test` task passes no
 * env). Run it deliberately:
 *
 *   DATABASE_URL=postgres://user@127.0.0.1:5432/postgres pnpm --filter @mcpshield/admission test
 *
 * The three outcomes this proves end to end are the three the MVP has: a licensed Kazakh bank that
 * is not sanctioned and applied from a corporate domain is approved, a sanctioned name is declined
 * whatever the register says, and an applicant the register does not know — or one that applied
 * from a free or throwaway mailbox — is left for a person.
 */

const NOW = Date.UTC(2027, 2, 14, 10, 30, 0, 456);
const TTL_MS = 24 * 60 * 60 * 1000;
const PLATFORM_ID = "evorra-it";

const KASPI_BIN = "971240001315";
/** Twelve digits the register seed does not hold. Synthetic: no real bank's BIN is used here. */
const UNKNOWN_BIN = "123456789012";
const UNLISTED_BIN = "111111111111";

describe.skipIf(process.env["DATABASE_URL"] === undefined)(
  "admission orchestrator on live Postgres and live Cedar",
  () => {
    let database: TestDatabase;
    let engine: PolicyEngine;
    let orchestrator: AdmissionOrchestrator;
    let issued = 0;

    beforeAll(async () => {
      database = await createAdmissionTestDatabase("orchestrator");
      engine = await createPolicyEngine();
      orchestrator = createAdmissionOrchestrator({
        clock: () => new Date(NOW),
        idSource: () => {
          issued += 1;
          return signalId(`S${String(issued)}x`);
        },
        signalTtlMs: TTL_MS,
        policyEngine: engine,
        platformId: PLATFORM_ID,
        policies: { "admission-example": ADMISSION_EXAMPLE_POLICY },
      });
    }, 120_000);

    afterAll(async () => {
      await database.dispose();
    }, 60_000);

    async function seed(
      tag: string,
      organisation: {
        readonly legalName: string;
        readonly identifierValue: string;
        readonly identifierType?: string;
        readonly applicant?: string;
      },
    ): Promise<string> {
      const id = applicationId(tag);
      await database.db.insert(tenantApplications).values({
        id,
        applicantSub: organisation.applicant ?? `${tag.toLowerCase()}@applicant.example`,
        orgLegalName: organisation.legalName,
        orgCountry: "KZ",
        orgIdentifierType: organisation.identifierType ?? "kz_bin",
        orgIdentifierValue: organisation.identifierValue,
        requestedWorkspaceSlug: `applicant-${tag.toLowerCase()}`,
        state: "collecting",
        expiresAt: new Date(NOW + TTL_MS),
      });
      return id;
    }

    async function orchestrate(id: string): Promise<OrchestrateResult> {
      return orchestrator.orchestrate(database.db, { applicationId: id });
    }

    async function applicationRow(id: string) {
      const rows = await database.db
        .select()
        .from(tenantApplications)
        .where(eq(tenantApplications.id, id));
      return rows[0];
    }

    async function signalsOf(id: string) {
      const rows = await database.db
        .select()
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, id));
      return rows
        .map((row) => ({
          kind: row.signalKind,
          outcome: row.outcome,
          id: row.id,
          active: row.supersededAt === null,
        }))
        .sort((a, b) => (a.kind < b.kind ? -1 : 1));
    }

    it("approves a licensed Kazakh bank that is not sanctioned", async () => {
      const id = await seed("APPROVE", { legalName: "Acme Bank JSC", identifierValue: KASPI_BIN });

      const result = await orchestrate(id);

      expect(result).toMatchObject({
        kind: "decided",
        applicationId: id,
        outcome: "auto_approve",
        decidedAt: new Date(NOW),
        pdpReasons: ["admission-example"],
      });
      const row = await applicationRow(id);
      expect(row?.state).toBe("decided");
      expect(row?.decisionOutcome).toBe("auto_approve");
      expect(row?.decidedAt).toEqual(new Date(NOW));
      expect(
        (await signalsOf(id)).map(({ kind, outcome, active }) => ({ kind, outcome, active })),
      ).toEqual([
        { kind: "email_domain", outcome: "corporate", active: true },
        { kind: "kz_bvu_registry", outcome: "match", active: true },
        { kind: "ofac_sdn", outcome: "no_match", active: true },
      ]);
    });

    it.each([
      ["FREEMAIL", "treasury@gmail.com", "free_webmail"],
      ["THROWAWAY", "treasury@mailinator.com", "disposable"],
    ])(
      "leaves a licensed, unsanctioned bank with a %s contact for a person",
      async (tag, applicant, outcome) => {
        const id = await seed(tag, {
          legalName: "Acme Bank JSC",
          identifierValue: KASPI_BIN,
          applicant,
        });

        const result = await orchestrate(id);

        expect(result).toMatchObject({ kind: "deferred", reason: "incomplete_signals" });
        expect(
          result.kind === "deferred" ? result.signals.map((signal) => signal.outcome) : [],
        ).toEqual(["match", "no_match", outcome]);
        const row = await applicationRow(id);
        expect(row?.state).toBe("collecting");
        expect(row?.decisionOutcome).toBeNull();
        expect((await signalsOf(id)).map(({ kind, outcome: o }) => ({ kind, outcome: o }))).toEqual(
          [
            { kind: "email_domain", outcome },
            { kind: "kz_bvu_registry", outcome: "match" },
            { kind: "ofac_sdn", outcome: "no_match" },
          ],
        );
      },
    );

    it("declines a sanctioned name the register does not know", async () => {
      const id = await seed("VTBKZ", {
        legalName: "BANK VTB KAZAKHSTAN JOINT STOCK COMPANY",
        identifierValue: UNLISTED_BIN,
      });

      const result = await orchestrate(id);

      expect(result).toMatchObject({ kind: "decided", outcome: "auto_decline", pdpReasons: [] });
      const row = await applicationRow(id);
      expect(row?.state).toBe("decided");
      expect(row?.decisionOutcome).toBe("auto_decline");
      expect((await signalsOf(id)).map(({ kind, outcome }) => ({ kind, outcome }))).toEqual([
        { kind: "email_domain", outcome: "corporate" },
        { kind: "kz_bvu_registry", outcome: "no_match" },
        { kind: "ofac_sdn", outcome: "match" },
      ]);
    });

    it("declines a licensed BIN under a sanctioned name, and screens only the spelling it is given", async () => {
      const listed = await seed("SBERLISTED", {
        legalName: "Sberbank of Russia",
        identifierValue: KASPI_BIN,
      });
      expect(await orchestrate(listed)).toMatchObject({ kind: "decided", outcome: "auto_decline" });

      // The bare short name is not a strong alias on the snapshot, and screening is exact after
      // normalisation: v1 does not see it, so the PDP sees a clean screening and approves.
      const bare = await seed("SBERBARE", { legalName: "Sberbank", identifierValue: KASPI_BIN });
      const result = await orchestrate(bare);
      expect(result).toMatchObject({ kind: "decided", outcome: "auto_approve" });
      expect(result.kind === "decided" ? result.signals[1]?.outcome : undefined).toBe("no_match");
    });

    it("leaves an applicant the register does not know for a person, keeping all three readings", async () => {
      const id = await seed("DEFER", { legalName: "Unknown Ltd", identifierValue: UNKNOWN_BIN });

      const first = await orchestrate(id);

      expect(first).toMatchObject({ kind: "deferred", reason: "incomplete_signals" });
      const row = await applicationRow(id);
      expect(row?.state).toBe("collecting");
      expect(row?.decisionOutcome).toBeNull();
      expect(row?.decidedAt).toBeNull();
      const signals = await signalsOf(id);
      expect(signals.map(({ kind, outcome }) => ({ kind, outcome }))).toEqual([
        { kind: "email_domain", outcome: "corporate" },
        { kind: "kz_bvu_registry", outcome: "no_match" },
        { kind: "ofac_sdn", outcome: "no_match" },
      ]);

      // A second run finds all three readings active and reuses them rather than recording new ones.
      const second = await orchestrate(id);
      expect(second).toEqual(first);
      expect(await signalsOf(id)).toEqual(signals);
    });

    it("defers a non-KZ identifier without recording anything", async () => {
      const id = await seed("GENERIC", {
        legalName: "Acme GmbH",
        identifierValue: "HRB 123456",
        identifierType: "generic",
      });

      const result = await orchestrate(id);

      expect(result).toMatchObject({ kind: "deferred", reason: "non_kz_identifier" });
      expect(await signalsOf(id)).toEqual([]);
      expect((await applicationRow(id))?.state).toBe("collecting");
    });

    it("refuses a second run on a decided application and leaves the row as it was", async () => {
      const id = await seed("TWICE", { legalName: "Acme Twice JSC", identifierValue: KASPI_BIN });
      expect(await orchestrate(id)).toMatchObject({ kind: "decided", outcome: "auto_approve" });
      const before = await applicationRow(id);
      const signalsBefore = await signalsOf(id);

      const again = await orchestrate(id);

      expect(again).toEqual({ kind: "refused", code: "application_not_collecting" });
      expect(await applicationRow(id)).toEqual(before);
      expect(await signalsOf(id)).toEqual(signalsBefore);
    });

    it("decides a new application from an applicant whose last one was decided", async () => {
      const applicant = "repeat@applicant.example";
      const first = await seed("REPEATONE", {
        legalName: "Repeat Bank JSC",
        identifierValue: KASPI_BIN,
        applicant,
      });
      expect(await orchestrate(first)).toMatchObject({ kind: "decided" });

      // The partial unique index covers `submitted` and `collecting` only, so the address is free.
      const second = await seed("REPEATTWO", {
        legalName: "Repeat Bank JSC",
        identifierValue: KASPI_BIN,
        applicant,
      });
      expect(await orchestrate(second)).toMatchObject({
        kind: "decided",
        applicationId: second,
        outcome: "auto_approve",
      });
    });

    it("will not reuse an expired reading, and decides nothing on it", async () => {
      const id = await seed("STALE", { legalName: "Stale Bank JSC", identifierValue: KASPI_BIN });
      await database.db.insert(tenantApplicationSignals).values({
        id: signalId("STALEKZ"),
        applicationId: id,
        signalKind: "kz_bvu_registry",
        outcome: "match",
        payload: {},
        source: "kz_bvu_registry:v1",
        collectedAt: new Date(NOW - TTL_MS),
        expiresAt: new Date(NOW),
      });

      const result = await orchestrate(id);

      expect(result).toMatchObject({ kind: "deferred", reason: "collector_unavailable" });
      expect((await applicationRow(id))?.state).toBe("collecting");
      expect((await signalsOf(id)).map(({ id: signal }) => signal)).toEqual([signalId("STALEKZ")]);
    });
  },
);
