import { tenantApplications, tenantApplicationSignals } from "@mcpshield/db";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createEmailDomainCollector, domainOf } from "./email-domain";
import {
  classifyEmailDomain,
  DISPOSABLE_COUNT,
  DISPOSABLE_DOMAINS,
  EMAIL_DOMAIN_SNAPSHOT_DATE,
  FREE_WEBMAIL_COUNT,
  FREE_WEBMAIL_DOMAINS,
} from "./email-domain-data";
import {
  answer,
  captureStderr,
  fakeTx,
  sqlError,
  tableName,
  type Answer,
  type Fake,
} from "./test-support";
import type { CollectEmailDomainResult } from "./types";

/**
 * The `email_domain` collector, with the database faked.
 *
 * The write is proved against a real PostgreSQL in `email-domain.integration.test.ts`, where the
 * table's CHECKs — the 0017 pairing of kind and outcome among them — get a say. What is pinned here
 * is the reasoning: the three outcomes, the domain that was looked up, the order of the reads before
 * the insert, and that nothing past a malformed address touches the database at all.
 *
 * Every listed domain under test is read out of the snapshot rather than written as a literal, so
 * curating the lists cannot make this suite pass for the wrong reason. The literals that remain are
 * domains that must be on neither list, and the suite asserts that premise before relying on it.
 */

const APPLICATION = "app_AAAAAAAAAAAAAAAAAAAAAA";
const SIGNAL = "sig_BBBBBBBBBBBBBBBBBBBBBB";
const NOW = 1_700_000_000_000;

/** 30 days, the lifetime this source's doc comment recommends. The collector has no default. */
const TTL_MS = 30 * 24 * 60 * 60 * 1000;

/** A domain on neither list. The premise is asserted below, not assumed. */
const CORPORATE = "acme-bank.kz";

const APPLICATIONS = tableName(tenantApplications);
const SIGNALS = tableName(tenantApplicationSignals);

function first(list: readonly string[]): string {
  const value = list[0];
  if (value === undefined) {
    throw new Error("the snapshot list is empty");
  }
  return value;
}

const FREE = first(FREE_WEBMAIL_DOMAINS);
const DISPOSABLE = first(DISPOSABLE_DOMAINS);

function collector(
  overrides: {
    readonly clock?: () => Date;
    readonly idSource?: () => string;
    readonly signalTtlMs?: number;
  } = {},
): ReturnType<typeof createEmailDomainCollector> {
  return createEmailDomainCollector({
    clock: overrides.clock ?? (() => new Date(NOW)),
    idSource: overrides.idSource ?? (() => SIGNAL),
    signalTtlMs: overrides.signalTtlMs ?? TTL_MS,
  });
}

function readyAnswers(): readonly Answer[] {
  return [
    answer(tenantApplications, [{ state: "collecting" }]),
    answer(tenantApplicationSignals, []),
  ];
}

async function collect(
  applicantSub: string,
  options: {
    readonly answers?: readonly Answer[];
    readonly failAt?: string;
    readonly error?: Error;
    readonly config?: Parameters<typeof collector>[0];
  } = {},
): Promise<{ readonly result: CollectEmailDomainResult; readonly fake: Fake }> {
  const fake = fakeTx({
    answers: options.answers ?? readyAnswers(),
    ...(options.failAt === undefined ? {} : { failAt: options.failAt }),
    ...(options.error === undefined ? {} : { error: options.error }),
  });
  const result = await collector(options.config).collect(fake.tx, {
    applicationId: APPLICATION,
    applicantSub,
  });
  return { result, fake };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the snapshot this suite classifies against", () => {
  it("keeps the two lists disjoint, so the order of the lookups never decides anything", () => {
    const free = new Set(FREE_WEBMAIL_DOMAINS);
    expect(DISPOSABLE_DOMAINS.filter((domain) => free.has(domain))).toEqual([]);
  });

  it("holds each domain once, in lower case, as a bare domain", () => {
    for (const list of [FREE_WEBMAIL_DOMAINS, DISPOSABLE_DOMAINS]) {
      expect(new Set(list).size).toBe(list.length);
      for (const domain of list) {
        expect(domain).toBe(domain.normalize("NFC").toLowerCase());
        expect(domain).toMatch(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/);
      }
    }
  });

  it("lists no reserved test name, so every fixture's applicant stays approvable", () => {
    for (const domain of [...FREE_WEBMAIL_DOMAINS, ...DISPOSABLE_DOMAINS]) {
      expect(domain).not.toMatch(/\.(example|test|invalid|localhost)$/);
    }
  });

  it("states its own sizes and date", () => {
    expect(FREE_WEBMAIL_COUNT).toBe(FREE_WEBMAIL_DOMAINS.length);
    expect(DISPOSABLE_COUNT).toBe(DISPOSABLE_DOMAINS.length);
    expect(FREE_WEBMAIL_COUNT).toBeGreaterThanOrEqual(24);
    expect(DISPOSABLE_COUNT).toBeGreaterThanOrEqual(12);
    expect(EMAIL_DOMAIN_SNAPSHOT_DATE).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("names the providers the specification asked for", () => {
    for (const domain of ["gmail.com", "outlook.com", "mail.ru", "yandex.kz", "proton.me"]) {
      expect(FREE_WEBMAIL_DOMAINS).toContain(domain);
    }
    for (const domain of ["mailinator.com", "yopmail.com", "10minutemail.com", "maildrop.cc"]) {
      expect(DISPOSABLE_DOMAINS).toContain(domain);
    }
  });

  it("is frozen, and a caller cannot extend what a later reading says", () => {
    expect(Object.isFrozen(FREE_WEBMAIL_DOMAINS)).toBe(true);
    expect(Object.isFrozen(DISPOSABLE_DOMAINS)).toBe(true);
    expect(() => (FREE_WEBMAIL_DOMAINS as string[]).push(CORPORATE)).toThrow(TypeError);
    expect(classifyEmailDomain(CORPORATE)).toBe("corporate");
  });

  it("does not hold the corporate domain this suite relies on being absent", () => {
    expect(FREE_WEBMAIL_DOMAINS).not.toContain(CORPORATE);
    expect(DISPOSABLE_DOMAINS).not.toContain(CORPORATE);
  });
});

describe("domainOf", () => {
  it.each([
    ["treasury@acme-bank.kz", "acme-bank.kz"],
    ["Treasury@ACME-Bank.KZ", "acme-bank.kz"],
    ['"a@b"@acme-bank.kz', "acme-bank.kz"],
    ["x@café.kz", "café.kz"],
    ["x@cafe\u0301.kz", "café.kz"],
    ["x@xn--caf-dma.kz", "xn--caf-dma.kz"],
  ])("reads %j as %j", (address, domain) => {
    expect(domainOf(address)).toBe(domain);
  });
});

describe("createEmailDomainCollector", () => {
  it("records corporate for a domain on neither list and reads the application first", async () => {
    const { result, fake } = await collect(`treasury@${CORPORATE}`);

    expect(result).toEqual({
      ok: true,
      signalId: SIGNAL,
      outcome: "corporate",
      screenedDomain: CORPORATE,
      collectedAt: new Date(NOW),
      expiresAt: new Date(NOW + TTL_MS),
    });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`, `insert:${SIGNALS}`]);
  });

  it.each(FREE_WEBMAIL_DOMAINS.map((domain) => [domain]))(
    "records free_webmail for %s",
    async (domain) => {
      const { result } = await collect(`ops@${domain}`);
      expect(result.ok ? result.outcome : result.code).toBe("free_webmail");
    },
  );

  it.each(DISPOSABLE_DOMAINS.map((domain) => [domain]))(
    "records disposable for %s",
    async (domain) => {
      const { result } = await collect(`ops@${domain}`);
      expect(result.ok ? result.outcome : result.code).toBe("disposable");
    },
  );

  it("classifies after lower-casing, so a capitalised provider is still that provider", async () => {
    const { result } = await collect(`Ops@${FREE.toUpperCase()}`);
    expect(result.ok ? [result.outcome, result.screenedDomain] : result.code).toEqual([
      "free_webmail",
      FREE,
    ]);
  });

  it("matches exact domains, not suffixes: a subdomain of a provider is somebody else's", async () => {
    const { result } = await collect(`ops@corp.${FREE}`);
    expect(result.ok ? result.outcome : result.code).toBe("corporate");
  });

  it("locks the application row and bounds the deduplication read", async () => {
    const { fake } = await collect(`treasury@${CORPORATE}`);
    expect(fake.modifiers).toEqual([`${APPLICATIONS}:for:update`, `${SIGNALS}:limit:1`]);
  });

  it("writes the kind, the outcome and the versioned source the table's CHECKs require", async () => {
    const { fake } = await collect(`ops@${DISPOSABLE}`);
    expect(fake.inserts).toEqual([
      {
        table: SIGNALS,
        values: {
          id: SIGNAL,
          applicationId: APPLICATION,
          signalKind: "email_domain",
          outcome: "disposable",
          payload: {
            screened_domain: DISPOSABLE,
            snapshot_date: EMAIL_DOMAIN_SNAPSHOT_DATE,
            free_webmail_count: FREE_WEBMAIL_COUNT,
            disposable_count: DISPOSABLE_COUNT,
          },
          source: "email_domain:v1",
          collectedAt: new Date(NOW),
          expiresAt: new Date(NOW + TTL_MS),
        },
      },
    ]);
  });
});

describe("the payload a reading leaves behind", () => {
  it.each([
    ["corporate", `treasury@${CORPORATE}`, CORPORATE],
    ["free_webmail", `ops@${FREE}`, FREE],
    ["disposable", `ops@${DISPOSABLE}`, DISPOSABLE],
  ])("carries the screened domain and both list sizes on %s", async (outcome, address, domain) => {
    const { fake } = await collect(address);
    const values = fake.inserts[0]?.values;
    expect(values?.["outcome"]).toBe(outcome);
    expect(values?.["payload"]).toEqual({
      screened_domain: domain,
      snapshot_date: EMAIL_DOMAIN_SNAPSHOT_DATE,
      free_webmail_count: FREE_WEBMAIL_COUNT,
      disposable_count: DISPOSABLE_COUNT,
    });
  });

  it("keeps the local part out of the row: only the domain is recorded", async () => {
    const { fake } = await collect(`chief.treasurer.private@${CORPORATE}`);
    expect(JSON.stringify(fake.inserts)).not.toContain("chief.treasurer.private");
  });
});

describe("inputs the collector refuses before touching the database", () => {
  it.each([
    ["no @", "treasury.acme-bank.kz"],
    ["nothing after the last @", "treasury@"],
    ["whitespace in the domain", "treasury@acme bank.kz"],
    ["a trailing space", "treasury@acme-bank.kz "],
    ["an empty address", ""],
    ["an address past the column's bound", `${"a".repeat(250)}@acme.kz`],
  ])("refuses %s", async (_label, address) => {
    const { result, fake } = await collect(address);
    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("refuses a malformed application id", async () => {
    const fake = fakeTx({ answers: readyAnswers() });
    const result = await collector().collect(fake.tx, {
      applicationId: "app_short",
      applicantSub: `x@${CORPORATE}`,
    });
    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("refuses a field it does not read, rather than ignoring it", async () => {
    const fake = fakeTx({ answers: readyAnswers() });
    const input = { applicationId: APPLICATION, applicantSub: `x@${CORPORATE}`, domain: FREE };
    const result = await collector().collect(fake.tx, input);
    expect(result).toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it.each([
    ["zero", 0],
    ["negative", -1],
    ["a fraction", 1.5],
    ["NaN", Number.NaN],
  ])("answers unavailable for a lifetime that is %s", async (_label, signalTtlMs) => {
    const { result, fake } = await collect(`x@${CORPORATE}`, { config: { signalTtlMs } });
    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toEqual([]);
  });
});

describe("the application the reading is about", () => {
  it("refuses when there is no such application, after one read", async () => {
    const { result, fake } = await collect(`x@${CORPORATE}`, {
      answers: [answer(tenantApplications, [])],
    });
    expect(result).toEqual({ ok: false, code: "application_not_found" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`]);
  });

  it.each([["submitted"], ["decided"], ["provisioned"], ["archived"]])(
    "refuses an application in state %s",
    async (state) => {
      const { result, fake } = await collect(`x@${CORPORATE}`, {
        answers: [answer(tenantApplications, [{ state }])],
      });
      expect(result).toEqual({ ok: false, code: "application_not_collecting" });
      expect(fake.inserts).toEqual([]);
    },
  );

  it("refuses when a reading of this kind is already active, after two reads", async () => {
    const { result, fake } = await collect(`x@${CORPORATE}`, {
      answers: [
        answer(tenantApplications, [{ state: "collecting" }]),
        answer(tenantApplicationSignals, [{ id: SIGNAL }]),
      ],
    });
    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(fake.log).toEqual([`select:${APPLICATIONS}`, `select:${SIGNALS}`]);
  });
});

describe("failures on the way to the row", () => {
  it("reads a lost race as already_active and says nothing to stderr", async () => {
    const stderr = captureStderr();
    const { result } = await collect(`x@${CORPORATE}`, {
      failAt: `insert:${SIGNALS}`,
      error: sqlError("23505"),
    });
    expect(result).toEqual({ ok: false, code: "already_active" });
    expect(stderr()).toEqual([]);
  });

  it("reads any other fault as unavailable, writing only the SQLSTATE", async () => {
    const stderr = captureStderr();
    const { result } = await collect(`chief@${CORPORATE}`, {
      failAt: `insert:${SIGNALS}`,
      error: Object.assign(sqlError("23514"), { message: `chief@${CORPORATE}` }),
    });
    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(stderr()).toEqual([
      `${JSON.stringify({ email_domain_collector_unavailable: true, sqlstate: "23514" })}\n`,
    ]);
  });

  it.each([
    ["a fraction", () => ({ getTime: () => NOW + 0.5 }) as Date],
    ["NaN", () => ({ getTime: () => Number.NaN }) as Date],
  ])("refuses a clock that reads %s without inserting", async (_label, clock) => {
    const { result, fake } = await collect(`x@${CORPORATE}`, { config: { clock } });
    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
  });

  it("refuses a broken id source without inserting", async () => {
    const { result, fake } = await collect(`x@${CORPORATE}`, {
      config: { idSource: () => "sig_short" },
    });
    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(fake.inserts).toEqual([]);
  });
});

describe("the shape of what the collector hands back", () => {
  it("freezes its result and its refusals", async () => {
    const { result } = await collect(`x@${CORPORATE}`);
    expect(Object.isFrozen(result)).toBe(true);
    const refused = await collect("nope");
    expect(Object.isFrozen(refused.result)).toBe(true);
  });

  it("is deterministic: one clock and one id source give one reading ten times", async () => {
    const first = await collect(`ops@${FREE}`);
    for (let index = 0; index < 10; index += 1) {
      const next = await collect(`ops@${FREE}`);
      expect(next.result).toEqual(first.result);
      expect(next.fake.inserts).toEqual(first.fake.inserts);
    }
  });

  it("makes no network call: classification is a lookup over the pinned lists", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => {
      throw new Error("network reached");
    });
    const { result } = await collect(`ops@${DISPOSABLE}`);
    expect(result.ok ? result.outcome : result.code).toBe("disposable");
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
