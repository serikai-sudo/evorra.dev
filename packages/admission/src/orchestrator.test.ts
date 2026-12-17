import {
  tenantApplications,
  tenantApplicationSignals,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import {
  ADMISSION_EXAMPLE_POLICY,
  buildAdmissionSchemaV1,
  createPolicyEngine,
  type AdmissionOutcome,
  type AuthorizationBundle,
  type AuthzDecision,
  type AuthzRequest,
  type PolicyEngine,
} from "@mcpshield/policy-engine";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { createAdmissionOrchestrator, mapPdpToOutcome } from "./orchestrator";
import {
  answer,
  applicationId,
  captureStderr,
  fakeTx,
  signalId,
  sqlError,
  tableName,
  type Answer,
  type Fake,
  type Row,
} from "./test-support";
import type { OrchestrateResult, OrchestratorConfig } from "./types";

/**
 * The orchestrator against a fake database and a fake PDP.
 *
 * `test-support.ts` fakes a transaction, which is what a collector receives. The orchestrator
 * receives a database and opens the transaction itself, and also issues `SET LOCAL` and an
 * `UPDATE` — so this suite wraps the shared fake rather than editing it: `begin`, `execute`,
 * `update:<table>`, `commit` and `rollback` land in the same log the collectors' own selects and
 * inserts do, and the order of everything that happens in one run is pinned by one array.
 *
 * Nothing here proves the SQL; `orchestrator.integration.test.ts` does, on a real database with the
 * real Cedar engine.
 */

const NOW = Date.UTC(2027, 2, 14, 10, 30, 0, 456);
const TTL_MS = 24 * 60 * 60 * 1000;
const PLATFORM_ID = "evorra-test";
const POLICIES = Object.freeze({ "admission-example": ADMISSION_EXAMPLE_POLICY });
const APP_ID = applicationId("ORCH");
const KASPI_BIN = "971240001315";
const LEGAL_NAME = "Acme Bank JSC";
const SANCTIONED_NAME = "BANK VTB KAZAKHSTAN JOINT STOCK COMPANY";
const CORPORATE_CONTACT = "treasury@acme-bank.kz";

const SIGNALS = tableName(tenantApplicationSignals);
const APPLICATIONS = tableName(tenantApplications);

type Harness = {
  readonly db: Database;
  readonly fake: Fake;
  readonly sets: Row[];
  readonly isolation: unknown[];
};

/**
 * A database that opens a transaction over the shared fake.
 *
 * The cast is the one `test-support.ts` already makes for the transaction itself, for the same
 * reason: drizzle's database type cannot be implemented honestly by hand.
 */
function fakeDb(
  fake: Fake,
  options: { readonly updateRows?: readonly Row[]; readonly updateError?: Error } = {},
): Harness {
  const sets: Row[] = [];
  const isolation: unknown[] = [];
  const tx = Object.assign(fake.tx, {
    execute: () => {
      fake.log.push("execute");
      return Promise.resolve({ rows: [], rowCount: 0 });
    },
    update: (table: unknown) => ({
      set: (values: Row) => ({
        where: () => ({
          returning: () => {
            fake.log.push(`update:${tableName(table)}`);
            sets.push(values);
            if (options.updateError !== undefined) {
              return Promise.reject(options.updateError);
            }
            return Promise.resolve(options.updateRows ?? [{ id: APP_ID }]);
          },
        }),
      }),
    }),
  });
  const db: object = {
    transaction: async (
      run: (transaction: DatabaseTransaction) => Promise<unknown>,
      config: unknown,
    ) => {
      fake.log.push("begin");
      isolation.push(config);
      try {
        const result = await run(tx);
        fake.log.push("commit");
        return result;
      } catch (error) {
        fake.log.push("rollback");
        throw error;
      }
    },
  };
  return { db: db as Database, fake, sets, isolation };
}

function applicationRow(overrides: Row = {}): Row {
  return {
    state: "collecting",
    applicantSub: CORPORATE_CONTACT,
    orgIdentifierType: "kz_bin",
    orgIdentifierValue: KASPI_BIN,
    orgLegalName: LEGAL_NAME,
    orgCountry: "KZ",
    ...overrides,
  };
}

/** The six answers three fresh collectors need after the orchestrator's own read. */
function collectorAnswers(): Answer[] {
  return [
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
  ];
}

function happyAnswers(row: Row = applicationRow()): Answer[] {
  return [answer(tenantApplications, [row]), ...collectorAnswers()];
}

type FakePdp = {
  readonly engine: PolicyEngine;
  readonly calls: { readonly request: AuthzRequest; readonly bundle: AuthorizationBundle }[];
};

function fakePdp(decide: AuthzDecision | (() => AuthzDecision)): FakePdp {
  const calls: { request: AuthzRequest; bundle: AuthorizationBundle }[] = [];
  const engine: PolicyEngine = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: (request, bundle) => {
      calls.push({ request, bundle });
      return typeof decide === "function" ? decide() : decide;
    },
    validate: () => ({ valid: true, errors: [], warnings: [] }),
  };
  return { engine, calls };
}

const ALLOW: AuthzDecision = { decision: "allow", reasons: ["admission-example"], errors: [] };
const DENY: AuthzDecision = { decision: "deny", reasons: [], errors: [] };
const DENY_WITH_ERRORS: AuthzDecision = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "invalid_bundle", severity: "error", message: "fixed text" }],
};

function counterIds(): () => string {
  const tags = ["KZONE", "OFACTWO", "THREE", "FOUR"];
  let next = 0;
  return () => {
    const tag = tags[next] ?? "MORE";
    next += 1;
    return signalId(tag);
  };
}

function orchestrator(engine: PolicyEngine, overrides: Partial<OrchestratorConfig> = {}) {
  return createAdmissionOrchestrator({
    clock: () => new Date(NOW),
    idSource: counterIds(),
    signalTtlMs: TTL_MS,
    policyEngine: engine,
    platformId: PLATFORM_ID,
    policies: POLICIES,
    ...overrides,
  });
}

async function run(
  answers: readonly Answer[],
  pdp: FakePdp,
  options: {
    readonly failAt?: string;
    readonly error?: Error;
    readonly updateRows?: readonly Row[];
    readonly updateError?: Error;
    readonly config?: Partial<OrchestratorConfig>;
    readonly id?: string;
  } = {},
): Promise<{ readonly result: OrchestrateResult; readonly harness: Harness }> {
  const fake = fakeTx({
    answers,
    ...(options.failAt === undefined ? {} : { failAt: options.failAt }),
    ...(options.error === undefined ? {} : { error: options.error }),
  });
  const harness = fakeDb(fake, {
    ...(options.updateRows === undefined ? {} : { updateRows: options.updateRows }),
    ...(options.updateError === undefined ? {} : { updateError: options.updateError }),
  });
  const result = await orchestrator(pdp.engine, options.config).orchestrate(harness.db, {
    applicationId: options.id ?? APP_ID,
  });
  return { result, harness };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("input", () => {
  it.each([
    ["empty", ""],
    ["too short", "app_short"],
    ["wrong prefix", `APP_${"A".repeat(22)}`],
    ["forbidden character", `app_${"A".repeat(21)}!`],
    ["too long", `app_${"A".repeat(23)}`],
  ])("refuses a malformed id (%s) without opening a transaction", async (_label, id) => {
    const { result, harness } = await run([], fakePdp(ALLOW), { id });

    expect(result).toEqual({ kind: "refused", code: "invalid_input" });
    expect(harness.fake.log).toEqual([]);
  });

  it("refuses a field it does not read", async () => {
    const pdp = fakePdp(ALLOW);
    const fake = fakeTx({});
    const harness = fakeDb(fake);
    const withExtra = { applicationId: APP_ID, bin: KASPI_BIN };

    const result = await orchestrator(pdp.engine).orchestrate(harness.db, withExtra);

    expect(result).toEqual({ kind: "refused", code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it.each([
    ["NaN", Number.NaN],
    ["a fraction", NOW + 0.5],
    ["beyond Date", 9e15],
  ])("refuses a clock that reads %s before touching the database", async (_label, value) => {
    const clock = () => ({ getTime: () => value }) as Date;
    const { result, harness } = await run(happyAnswers(), fakePdp(ALLOW), { config: { clock } });

    expect(result).toEqual({ kind: "refused", code: "unavailable" });
    expect(harness.fake.log).toEqual([]);
  });

  it("refuses a clock that throws", async () => {
    const clock = (): Date => {
      throw new Error("no time");
    };
    const { result, harness } = await run(happyAnswers(), fakePdp(ALLOW), { config: { clock } });

    expect(result).toEqual({ kind: "refused", code: "unavailable" });
    expect(harness.fake.log).toEqual([]);
  });
});

describe("the application row", () => {
  it("refuses an application that does not exist", async () => {
    const pdp = fakePdp(ALLOW);
    const { result, harness } = await run([answer(tenantApplications, [])], pdp);

    expect(result).toEqual({ kind: "refused", code: "application_not_found" });
    expect(harness.fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      `select:${APPLICATIONS}`,
      "commit",
    ]);
    expect(pdp.calls).toHaveLength(0);
  });

  it.each(["submitted", "decided", "provisioned", "archived"])(
    "refuses an application in state %s and records nothing",
    async (state) => {
      const pdp = fakePdp(ALLOW);
      const { result, harness } = await run(
        [answer(tenantApplications, [applicationRow({ state })])],
        pdp,
      );

      expect(result).toEqual({ kind: "refused", code: "application_not_collecting" });
      expect(harness.fake.inserts).toEqual([]);
      expect(harness.sets).toEqual([]);
      expect(pdp.calls).toHaveLength(0);
    },
  );

  it("defers a non-KZ identifier with nothing collected and nothing written", async () => {
    const pdp = fakePdp(ALLOW);
    const { result, harness } = await run(
      [answer(tenantApplications, [applicationRow({ orgIdentifierType: "generic" })])],
      pdp,
    );

    expect(result).toEqual({
      kind: "deferred",
      applicationId: APP_ID,
      reason: "non_kz_identifier",
      signals: [
        { kind: "kz_bvu_registry", outcome: "not_collected", signalId: null },
        { kind: "ofac_sdn", outcome: "not_collected", signalId: null },
        { kind: "email_domain", outcome: "not_collected", signalId: null },
      ],
    });
    expect(harness.fake.inserts).toEqual([]);
    expect(harness.sets).toEqual([]);
    expect(pdp.calls).toHaveLength(0);
  });

  it("reads the application under a row lock, in one serializable transaction", async () => {
    const { harness } = await run(happyAnswers(), fakePdp(ALLOW));

    expect(harness.fake.modifiers[0]).toBe(`${APPLICATIONS}:for:update`);
    expect(harness.isolation).toEqual([{ isolationLevel: "serializable" }]);
  });
});

describe("decisions", () => {
  it("approves on a PDP allow, writing the decision last and in the same transaction", async () => {
    const pdp = fakePdp(ALLOW);
    const { result, harness } = await run(happyAnswers(), pdp);

    expect(result).toEqual({
      kind: "decided",
      applicationId: APP_ID,
      outcome: "auto_approve",
      decidedAt: new Date(NOW),
      pdpReasons: ["admission-example"],
      signals: [
        { kind: "kz_bvu_registry", outcome: "match", signalId: signalId("KZONE") },
        { kind: "ofac_sdn", outcome: "no_match", signalId: signalId("OFACTWO") },
        { kind: "email_domain", outcome: "corporate", signalId: signalId("THREE") },
      ],
    });
    expect(harness.fake.log).toEqual([
      "begin",
      "execute",
      "execute",
      `select:${APPLICATIONS}`,
      `select:${APPLICATIONS}`,
      `select:${SIGNALS}`,
      `insert:${SIGNALS}`,
      `select:${APPLICATIONS}`,
      `select:${SIGNALS}`,
      `insert:${SIGNALS}`,
      `select:${APPLICATIONS}`,
      `select:${SIGNALS}`,
      `insert:${SIGNALS}`,
      `update:${APPLICATIONS}`,
      "commit",
    ]);
    expect(harness.sets).toEqual([
      { state: "decided", decisionOutcome: "auto_approve", decidedAt: new Date(NOW) },
    ]);
  });

  it("hands the PDP the admission request and the two entities, three outcomes pre-aggregated", async () => {
    const pdp = fakePdp(ALLOW);
    await run(happyAnswers(), pdp);

    expect(pdp.calls).toHaveLength(1);
    const call = pdp.calls[0];
    expect(call?.request).toEqual({
      principal: { type: "Application", id: APP_ID },
      action: "approveAdmission",
      resource: { type: "Platform", id: PLATFORM_ID },
      context: { snapshotDate: "2027-03-14" },
    });
    expect(call?.bundle.policies).toBe(POLICIES);
    expect(call?.bundle.schema).toContain("action approveAdmission");
    expect(call?.bundle.entities).toEqual([
      {
        uid: { type: "Application", id: APP_ID },
        attrs: {
          bin: KASPI_BIN,
          country: "KZ",
          kzBvuOutcome: "match",
          ofacOutcome: "no_match",
          emailDomainOutcome: "corporate",
        },
      },
      { uid: { type: "Platform", id: PLATFORM_ID }, attrs: { deploymentId: PLATFORM_ID } },
    ]);
  });

  it.each([
    ["ops@gmail.com", "free_webmail"],
    ["ops@Mail.RU", "free_webmail"],
    ["treasury@mailinator.com", "disposable"],
    ["treasury@acme-bank.kz", "corporate"],
  ])("classifies the contact %s as %s and hands that to the PDP", async (applicantSub, outcome) => {
    const pdp = fakePdp(DENY);
    const { result, harness } = await run(happyAnswers(applicationRow({ applicantSub })), pdp);

    const attrs = pdp.calls[0]?.bundle.entities[0]?.attrs;
    expect(
      attrs !== undefined && "emailDomainOutcome" in attrs ? attrs.emailDomainOutcome : "",
    ).toBe(outcome);
    expect(harness.fake.inserts.at(-1)?.values).toMatchObject({
      signalKind: "email_domain",
      outcome,
      source: "email_domain:v1",
    });
    expect(result.kind === "deferred" ? result.reason : result.kind).toBe("incomplete_signals");
  });

  it("sorts the PDP's reasons", async () => {
    const pdp = fakePdp({ decision: "allow", reasons: ["zeta", "alpha"], errors: [] });
    const { result } = await run(happyAnswers(), pdp);

    expect(result.kind === "decided" ? result.pdpReasons : undefined).toEqual(["alpha", "zeta"]);
  });

  it("declines when the PDP denies and the sanctions screening matched", async () => {
    const pdp = fakePdp(DENY);
    const { result, harness } = await run(
      happyAnswers(
        applicationRow({ orgIdentifierValue: "111111111111", orgLegalName: SANCTIONED_NAME }),
      ),
      pdp,
    );

    expect(result).toEqual({
      kind: "decided",
      applicationId: APP_ID,
      outcome: "auto_decline",
      decidedAt: new Date(NOW),
      pdpReasons: [],
      signals: [
        { kind: "kz_bvu_registry", outcome: "no_match", signalId: signalId("KZONE") },
        { kind: "ofac_sdn", outcome: "match", signalId: signalId("OFACTWO") },
        { kind: "email_domain", outcome: "corporate", signalId: signalId("THREE") },
      ],
    });
    expect(harness.sets).toEqual([
      { state: "decided", decisionOutcome: "auto_decline", decidedAt: new Date(NOW) },
    ]);
  });

  it("defers a deny without a sanctions match, committing the readings and nothing else", async () => {
    const pdp = fakePdp(DENY);
    const { result, harness } = await run(
      happyAnswers(
        applicationRow({ orgIdentifierValue: "123456789012", orgLegalName: "Unknown Ltd" }),
      ),
      pdp,
    );

    expect(result).toEqual({
      kind: "deferred",
      applicationId: APP_ID,
      reason: "incomplete_signals",
      signals: [
        { kind: "kz_bvu_registry", outcome: "no_match", signalId: signalId("KZONE") },
        { kind: "ofac_sdn", outcome: "no_match", signalId: signalId("OFACTWO") },
        { kind: "email_domain", outcome: "corporate", signalId: signalId("THREE") },
      ],
    });
    expect(harness.fake.log).not.toContain(`update:${APPLICATIONS}`);
    expect(harness.fake.log.at(-1)).toBe("commit");
    expect(harness.fake.inserts).toHaveLength(3);
  });

  it.each([
    ["a deny with errors", DENY_WITH_ERRORS],
    ["an allow with errors", { ...ALLOW, errors: DENY_WITH_ERRORS.errors }],
    ["an allow naming no policy", { decision: "allow" as const, reasons: [], errors: [] }],
  ])("defers %s as pdp_error and writes no decision", async (_label, decision) => {
    const { result, harness } = await run(happyAnswers(), fakePdp(decision));

    expect(result.kind === "deferred" ? result.reason : result.kind).toBe("pdp_error");
    expect(harness.sets).toEqual([]);
  });

  it("defers a PDP that throws as pdp_error", async () => {
    const pdp = fakePdp(() => {
      throw new Error("engine broke");
    });
    const { result, harness } = await run(happyAnswers(), pdp);

    expect(result.kind === "deferred" ? result.reason : result.kind).toBe("pdp_error");
    expect(harness.sets).toEqual([]);
  });
});

describe("collectors", () => {
  it("defers when the register collector is unavailable and never runs the screening", async () => {
    captureStderr();
    const pdp = fakePdp(ALLOW);
    const { result, harness } = await run(happyAnswers(), pdp, {
      failAt: `insert:${SIGNALS}`,
      error: sqlError("XX000"),
    });

    expect(result).toEqual({
      kind: "deferred",
      applicationId: APP_ID,
      reason: "collector_unavailable",
      signals: [
        { kind: "kz_bvu_registry", outcome: "not_collected", signalId: null },
        { kind: "ofac_sdn", outcome: "not_collected", signalId: null },
        { kind: "email_domain", outcome: "not_collected", signalId: null },
      ],
    });
    expect(harness.fake.log.filter((entry) => entry === `insert:${SIGNALS}`)).toHaveLength(1);
    expect(pdp.calls).toHaveLength(0);
  });

  it("defers when the screening refuses its input, keeping the register reading", async () => {
    const pdp = fakePdp(ALLOW);
    const { result } = await run(happyAnswers(applicationRow({ orgLegalName: "!!!" })), pdp);

    expect(result).toEqual({
      kind: "deferred",
      applicationId: APP_ID,
      reason: "collector_unavailable",
      signals: [
        { kind: "kz_bvu_registry", outcome: "match", signalId: signalId("KZONE") },
        { kind: "ofac_sdn", outcome: "not_collected", signalId: null },
        { kind: "email_domain", outcome: "not_collected", signalId: null },
      ],
    });
    expect(pdp.calls).toHaveLength(0);
  });

  it.each([
    ["no @", "treasury.acme-bank.kz"],
    ["nothing after the @", "treasury@"],
  ])(
    "defers when the domain collector refuses the contact (%s), keeping both readings",
    async (_label, applicantSub) => {
      const pdp = fakePdp(ALLOW);
      const { result, harness } = await run(happyAnswers(applicationRow({ applicantSub })), pdp);

      expect(result).toEqual({
        kind: "deferred",
        applicationId: APP_ID,
        reason: "collector_unavailable",
        signals: [
          { kind: "kz_bvu_registry", outcome: "match", signalId: signalId("KZONE") },
          { kind: "ofac_sdn", outcome: "no_match", signalId: signalId("OFACTWO") },
          { kind: "email_domain", outcome: "not_collected", signalId: null },
        ],
      });
      expect(harness.fake.inserts).toHaveLength(2);
      expect(harness.sets).toEqual([]);
      expect(pdp.calls).toHaveLength(0);
    },
  );

  it("does not reuse an active email_domain row whose outcome belongs to another kind", async () => {
    const pdp = fakePdp(ALLOW);
    const { result } = await run(
      [
        answer(tenantApplications, [applicationRow()]),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, []),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, []),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: signalId("EARLIER") }]),
        answer(tenantApplicationSignals, [
          { id: signalId("EARLIER"), outcome: "match", expiresAt: new Date(NOW + TTL_MS) },
        ]),
      ],
      pdp,
    );

    expect(result.kind === "deferred" ? result.reason : result.kind).toBe("collector_unavailable");
    expect(pdp.calls).toHaveLength(0);
  });

  it("defers when the id source is broken", async () => {
    const pdp = fakePdp(ALLOW);
    const { result } = await run(happyAnswers(), pdp, { config: { idSource: () => "nope" } });

    expect(result.kind === "deferred" ? result.reason : result.kind).toBe("collector_unavailable");
  });

  it("reuses a fresh active reading the collector refused as already_active", async () => {
    const pdp = fakePdp(ALLOW);
    const earlier = signalId("EARLIER");
    const { result, harness } = await run(
      [
        answer(tenantApplications, [applicationRow()]),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: earlier }]),
        answer(tenantApplicationSignals, [
          { id: earlier, outcome: "match", expiresAt: new Date(NOW + 1) },
        ]),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, []),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, []),
      ],
      pdp,
    );

    expect(result.kind === "decided" ? result.signals : undefined).toEqual([
      { kind: "kz_bvu_registry", outcome: "match", signalId: earlier },
      { kind: "ofac_sdn", outcome: "no_match", signalId: signalId("KZONE") },
      { kind: "email_domain", outcome: "corporate", signalId: signalId("OFACTWO") },
    ]);
    expect(harness.fake.modifiers).toContain(`${SIGNALS}:limit:1`);
    expect(harness.fake.inserts).toHaveLength(2);
  });

  it.each([
    ["no row", []],
    ["an expired row", [{ id: signalId("OLD"), outcome: "match", expiresAt: new Date(NOW) }]],
    ["a malformed id", [{ id: "sig_short", outcome: "match", expiresAt: new Date(NOW + TTL_MS) }]],
    [
      "an unknown outcome",
      [{ id: signalId("ODD"), outcome: "maybe", expiresAt: new Date(NOW + TTL_MS) }],
    ],
    ["no expiry", [{ id: signalId("ODD"), outcome: "match", expiresAt: null }]],
  ])("defers an already_active reading with %s", async (_label, rows) => {
    const pdp = fakePdp(ALLOW);
    const { result, harness } = await run(
      [
        answer(tenantApplications, [applicationRow()]),
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: signalId("EARLIER") }]),
        answer(tenantApplicationSignals, rows),
      ],
      pdp,
    );

    expect(result).toEqual({
      kind: "deferred",
      applicationId: APP_ID,
      reason: "collector_unavailable",
      signals: [
        { kind: "kz_bvu_registry", outcome: "not_collected", signalId: null },
        { kind: "ofac_sdn", outcome: "not_collected", signalId: null },
        { kind: "email_domain", outcome: "not_collected", signalId: null },
      ],
    });
    expect(harness.sets).toEqual([]);
    expect(pdp.calls).toHaveLength(0);
  });
});

describe("failures", () => {
  it("rolls the run back when the decision write lands on no row", async () => {
    const stderr = captureStderr();
    const { result, harness } = await run(happyAnswers(), fakePdp(ALLOW), { updateRows: [] });

    expect(result).toEqual({ kind: "refused", code: "unavailable" });
    expect(harness.fake.log.at(-1)).toBe("rollback");
    expect(harness.fake.log).not.toContain("commit");
    expect(stderr()).toEqual([]);
  });

  it("answers unavailable on a database error, writing only the SQLSTATE to stderr", async () => {
    const stderr = captureStderr();
    const { result, harness } = await run(happyAnswers(), fakePdp(ALLOW), {
      failAt: `select:${APPLICATIONS}`,
      error: Object.assign(sqlError("40001"), { message: `${LEGAL_NAME} ${KASPI_BIN}` }),
    });

    expect(result).toEqual({ kind: "refused", code: "unavailable" });
    expect(harness.fake.log.at(-1)).toBe("rollback");
    expect(stderr()).toEqual([
      `${JSON.stringify({ admission_orchestrator_unavailable: true, sqlstate: "40001" })}\n`,
    ]);
  });

  it("answers unavailable when the decision write itself fails", async () => {
    const stderr = captureStderr();
    const { result, harness } = await run(happyAnswers(), fakePdp(ALLOW), {
      updateError: sqlError("23514"),
    });

    expect(result).toEqual({ kind: "refused", code: "unavailable" });
    expect(harness.fake.log.at(-1)).toBe("rollback");
    expect(stderr().join("")).toContain('"sqlstate":"23514"');
  });
});

describe("result", () => {
  it("is frozen all the way down", async () => {
    const { result } = await run(happyAnswers(), fakePdp(ALLOW));

    expect(Object.isFrozen(result)).toBe(true);
    if (result.kind !== "decided") {
      throw new Error("expected a decision");
    }
    expect(Object.isFrozen(result.pdpReasons)).toBe(true);
    expect(Object.isFrozen(result.signals)).toBe(true);
    for (const signal of result.signals) {
      expect(Object.isFrozen(signal)).toBe(true);
    }
  });

  it("is the same for the same clock and ids, ten times over", async () => {
    const results: OrchestrateResult[] = [];
    for (let index = 0; index < 10; index += 1) {
      results.push((await run(happyAnswers(), fakePdp(ALLOW))).result);
    }
    for (const result of results) {
      expect(result).toEqual(results[0]);
    }
  });

  it("names neither the legal name nor the BIN in any result", async () => {
    for (const decision of [ALLOW, DENY, DENY_WITH_ERRORS]) {
      const { result } = await run(happyAnswers(), fakePdp(decision));
      const text = JSON.stringify(result);
      expect(text).not.toContain(LEGAL_NAME);
      expect(text).not.toContain(KASPI_BIN);
    }
  });
});

/**
 * Every outcome triple a policy can be asked about, judged by the real Cedar engine over the example
 * policy and then routed. The table is the fail-safe rule written out: approve only on a register
 * match with a clean screening and a corporate contact domain, decline only on a sanctions match,
 * and send everything else to a person — including `kz_bvu_registry = no_match` and a free or
 * throwaway contact, neither of which is evidence of anything wrong.
 */
describe("routing over the real engine and the example policy", () => {
  const OUTCOMES: readonly AdmissionOutcome[] = [
    "match",
    "no_match",
    "inconclusive",
    "error",
    "unknown",
  ];
  const DOMAINS: readonly AdmissionOutcome[] = [
    "corporate",
    "free_webmail",
    "disposable",
    "inconclusive",
    "error",
    "unknown",
  ];
  const CASES = OUTCOMES.flatMap((kz) =>
    OUTCOMES.flatMap((ofac) => DOMAINS.map((email) => [kz, ofac, email] as const)),
  );
  let engine: PolicyEngine;

  beforeAll(async () => {
    engine = await createPolicyEngine();
  }, 60_000);

  function expected(kz: AdmissionOutcome, ofac: AdmissionOutcome, email: AdmissionOutcome): string {
    if (kz === "match" && ofac === "no_match" && email === "corporate") {
      return "auto_approve";
    }
    if (ofac === "match") {
      return "auto_decline";
    }
    return "incomplete_signals";
  }

  it("covers all hundred and fifty triples", () => {
    expect(CASES).toHaveLength(150);
  });

  it.each(CASES)("kz_bvu_registry=%s, ofac_sdn=%s, email_domain=%s", (kz, ofac, email) => {
    const decision = engine.authorize(
      {
        principal: { type: "Application", id: APP_ID },
        action: "approveAdmission",
        resource: { type: "Platform", id: PLATFORM_ID },
        context: { snapshotDate: "2027-03-14" },
      },
      {
        policies: POLICIES,
        schema: buildAdmissionSchemaV1(),
        entities: [
          {
            uid: { type: "Application", id: APP_ID },
            attrs: {
              bin: KASPI_BIN,
              country: "KZ",
              kzBvuOutcome: kz,
              ofacOutcome: ofac,
              emailDomainOutcome: email,
            },
          },
          { uid: { type: "Platform", id: PLATFORM_ID }, attrs: { deploymentId: PLATFORM_ID } },
        ],
      },
    );
    expect(decision.errors).toEqual([]);

    const routed = mapPdpToOutcome(decision, ofac);

    expect(routed.kind === "decided" ? routed.outcome : routed.reason).toBe(
      expected(kz, ofac, email),
    );
  });
});
