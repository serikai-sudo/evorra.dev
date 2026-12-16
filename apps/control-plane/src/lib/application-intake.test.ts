import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { Database } from "@mcpshield/db";
import { type SQL } from "drizzle-orm";
import { PgDialect } from "drizzle-orm/pg-core";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ACTIVE_APPLICANT_INDEX,
  parseApplication,
  submitApplication,
  type IntakeResult,
} from "./application-intake";
import { FIELD_ERROR_TEXT } from "./apply-view";

const dialect = new PgDialect();
const NOW = Date.UTC(2026, 11, 16, 9, 0, 0, 123);
const TTL = 2_592_000_000;
const FIXED_BYTES = new Uint8Array(16).fill(7);
const FIXED_ID = `app_${Buffer.from(FIXED_BYTES).toString("base64url")}`;

const VALID = Object.freeze({
  applicantSub: "Founder@Acme-Bank.KZ",
  orgLegalName: "Acme Bank JSC",
  orgCountry: "KZ",
  orgIdentifierType: "kz_bin",
  orgIdentifierValue: "971240001315",
  requestedWorkspaceSlug: "acme-bank",
});

type Logged = { readonly step: string; readonly sql?: string; readonly params?: unknown[] };

/**
 * A database that records, in order, everything it was asked to do. `failInsert` makes the
 * INSERT throw what a driver would, with an own `code` and `constraint`.
 */
function fakeDb(options: { failInsert?: Error } = {}): {
  db: Database;
  log: Logged[];
} {
  const log: Logged[] = [];
  const tx = {
    execute: (query: SQL) => {
      const rendered = dialect.sqlToQuery(query);
      const step = /^\s*INSERT/i.test(rendered.sql) ? "insert" : "execute";
      log.push({ step, sql: rendered.sql, params: rendered.params });
      if (step === "insert" && options.failInsert !== undefined) {
        return Promise.reject(options.failInsert);
      }
      return Promise.resolve({ rows: [] });
    },
    select: () => {
      log.push({ step: "select" });
      throw new Error("the intake writer must not read");
    },
    insert: () => {
      log.push({ step: "builder-insert" });
      throw new Error("the intake writer must not use the insert builder");
    },
  };
  const db: object = {
    transaction: async (
      run: (handle: typeof tx) => Promise<unknown>,
      config?: unknown,
    ): Promise<unknown> => {
      log.push({ step: `begin:${JSON.stringify(config ?? null)}` });
      try {
        const value = await run(tx);
        log.push({ step: "commit" });
        return value;
      } catch (error) {
        log.push({ step: "rollback" });
        throw error;
      }
    },
  };
  return { db: db as Database, log };
}

function deps(db: Database, overrides: Partial<{ clock: () => number; ttlMs: number }> = {}) {
  return {
    db,
    clock: overrides.clock ?? (() => NOW),
    ttlMs: overrides.ttlMs ?? TTL,
    random: () => FIXED_BYTES,
  };
}

function driverError(code: string, constraint?: string): Error {
  const error = new Error(`failed: insert into tenant_applications values (secret@leak.kz)`);
  Object.defineProperty(error, "code", { value: code });
  if (constraint !== undefined) {
    Object.defineProperty(error, "constraint", { value: constraint });
  }
  return Object.assign(new Error("Failed query: params secret@leak.kz"), { cause: error });
}

function expectInvalid(result: IntakeResult, field: string, error: keyof typeof FIELD_ERROR_TEXT) {
  expect(result.ok).toBe(false);
  if (result.ok || result.code !== "invalid_input") throw new Error("expected invalid_input");
  expect(result.errors).toMatchObject({ [field]: error });
  expect(result.fieldErrors[field]).toBe(FIELD_ERROR_TEXT[error]);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("submitApplication: the one row it writes", () => {
  it("inserts a collecting application with a minted id and a lifetime from the clock", async () => {
    const { db, log } = fakeDb();
    const result = await submitApplication(deps(db), VALID);
    expect(result).toEqual({ ok: true, applicationId: FIXED_ID });
    expect(FIXED_ID).toMatch(/^app_[A-Za-z0-9_-]{22}$/);
    expect(Object.isFrozen(result)).toBe(true);
    expect(log.map((entry) => entry.step)).toEqual([
      "begin:null",
      "execute",
      "execute",
      "insert",
      "commit",
    ]);
    const insert = log.find((entry) => entry.step === "insert");
    expect(insert?.sql?.replace(/\s+/g, " ")).toContain(
      "INSERT INTO tenant_applications ( id, applicant_sub, org_legal_name, org_country, org_identifier_type, org_identifier_value, requested_workspace_slug, state, created_at, expires_at ) VALUES",
    );
    expect(insert?.sql).toContain("'collecting'");
    expect(insert?.sql).not.toMatch(/returning|decision_outcome|decided_at|provisioned/i);
    expect(insert?.params).toEqual([
      FIXED_ID,
      "founder@acme-bank.kz",
      "Acme Bank JSC",
      "KZ",
      "kz_bin",
      "971240001315",
      "acme-bank",
      new Date(NOW),
      new Date(NOW + TTL),
    ]);
  });

  it("bounds the transaction before it writes", async () => {
    const { db, log } = fakeDb();
    await submitApplication(deps(db), VALID);
    expect(log[1]?.sql).toBe("SET LOCAL lock_timeout = '5000ms'");
    expect(log[2]?.sql).toBe("SET LOCAL statement_timeout = '5000ms'");
  });

  it("stores the address in its one spelling", async () => {
    const { db, log } = fakeDb();
    await submitApplication(deps(db), { ...VALID, applicantSub: "  A@X.KZ " });
    expect(log.find((entry) => entry.step === "insert")?.params?.[1]).toBe("a@x.kz");
  });

  it("accepts another jurisdiction's register number as text", async () => {
    const { db } = fakeDb();
    const result = await submitApplication(deps(db), {
      ...VALID,
      orgCountry: "DE",
      orgIdentifierType: "generic",
      orgIdentifierValue: "HRB 12345",
    });
    expect(result.ok).toBe(true);
  });
});

describe("submitApplication: a malformed application writes nothing", () => {
  const cases: [string, Record<string, unknown>, string, keyof typeof FIELD_ERROR_TEXT][] = [
    ["an address that is not one", { applicantSub: "founder" }, "applicantSub", "email"],
    ["an address with a space", { applicantSub: "foun der@acme.kz" }, "applicantSub", "email"],
    ["an empty name", { orgLegalName: "   " }, "orgLegalName", "legal_name"],
    ["a name with a bidi mark", { orgLegalName: "Acme‮Bank" }, "orgLegalName", "legal_name"],
    ["a name of 257 characters", { orgLegalName: "a".repeat(257) }, "orgLegalName", "legal_name"],
    ["a lower-case country", { orgCountry: "kz" }, "orgCountry", "country"],
    ["a three-letter country", { orgCountry: "KAZ" }, "orgCountry", "country"],
    ["an unknown register", { orgIdentifierType: "ssn" }, "orgIdentifierType", "identifier_type"],
    [
      "a BIN of ten digits",
      { orgIdentifierValue: "9712400013" },
      "orgIdentifierValue",
      "bin_digits",
    ],
    [
      "a BIN with a letter",
      { orgIdentifierValue: "97124000131A" },
      "orgIdentifierValue",
      "bin_digits",
    ],
    [
      "a foreign number of 65 characters",
      { orgIdentifierType: "generic", orgIdentifierValue: "x".repeat(65) },
      "orgIdentifierValue",
      "identifier_text",
    ],
    [
      "a slug with an underscore",
      { requestedWorkspaceSlug: "Acme_Bank" },
      "requestedWorkspaceSlug",
      "slug",
    ],
    [
      "a slug with a double hyphen",
      { requestedWorkspaceSlug: "a--b" },
      "requestedWorkspaceSlug",
      "slug",
    ],
    [
      "a slug of 64 characters",
      { requestedWorkspaceSlug: "a".repeat(64) },
      "requestedWorkspaceSlug",
      "slug",
    ],
    ["a field that is not a string", { orgLegalName: 42 }, "orgLegalName", "legal_name"],
  ];

  it.each(cases)("%s", async (_name, change, field, error) => {
    const { db, log } = fakeDb();
    const result = await submitApplication(deps(db), { ...VALID, ...change });
    expectInvalid(result, field, error);
    expect(log).toEqual([]);
  });

  it("lists every wrong field at once", () => {
    const parsed = parseApplication({
      ...VALID,
      orgIdentifierValue: "9712400013",
      requestedWorkspaceSlug: "Acme_Bank",
    });
    expect(parsed).toEqual({
      ok: false,
      errors: { orgIdentifierValue: "bin_digits", requestedWorkspaceSlug: "slug" },
    });
  });

  it("reads own data properties only, never a getter or the prototype", async () => {
    const { db, log } = fakeDb();
    const getter = jest_getter();
    const inherited = Object.create(VALID) as object;
    expect((await submitApplication(deps(db), getter.input)).ok).toBe(false);
    expect(getter.called()).toBe(false);
    expect((await submitApplication(deps(db), inherited)).ok).toBe(false);
    expect((await submitApplication(deps(db), null)).ok).toBe(false);
    expect(log).toEqual([]);
  });

  it("says nothing the applicant typed back in its sentences", () => {
    for (const text of Object.values(FIELD_ERROR_TEXT)) {
      expect(text).not.toMatch(/acme|971240|founder/i);
    }
  });
});

function jest_getter(): { input: object; called: () => boolean } {
  let touched = false;
  const input = { ...VALID };
  Object.defineProperty(input, "orgLegalName", {
    enumerable: true,
    get: () => {
      touched = true;
      return "Acme Bank JSC";
    },
  });
  return { input, called: () => touched };
}

describe("submitApplication: the register's answers", () => {
  it("reads the live-application index as already applied, and nothing is committed", async () => {
    const { db, log } = fakeDb({ failInsert: driverError("23505", ACTIVE_APPLICANT_INDEX) });
    const stderr = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    expect(await submitApplication(deps(db), VALID)).toEqual({
      ok: false,
      code: "already_applied",
    });
    expect(log.map((entry) => entry.step)).toEqual([
      "begin:null",
      "execute",
      "execute",
      "insert",
      "rollback",
    ]);
    expect(stderr).not.toHaveBeenCalled();
  });

  it("reads any other unique violation as a fault, not as the applicant's answer", async () => {
    const { db } = fakeDb({ failInsert: driverError("23505", "tenant_applications_pkey") });
    const stderr = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    expect(await submitApplication(deps(db), VALID)).toEqual({ ok: false, code: "unavailable" });
    expect(stderr).toHaveBeenCalledTimes(1);
  });

  it("answers any other failure with unavailable and one line holding only the SQLSTATE", async () => {
    const { db } = fakeDb({ failInsert: driverError("42501") });
    const lines: string[] = [];
    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      lines.push(String(chunk));
      return true;
    });
    expect(await submitApplication(deps(db), VALID)).toEqual({ ok: false, code: "unavailable" });
    expect(lines).toEqual([
      `${JSON.stringify({ application_intake_unavailable: true, sqlstate: "42501" })}\n`,
    ]);
    expect(lines.join("")).not.toMatch(/acme|971240|founder|leak/i);
  });

  const brokenClocks: [string, () => number][] = [
    [
      "throws",
      () => {
        throw new Error("no clock");
      },
    ],
    ["NaN", () => Number.NaN],
    ["fractional", () => NOW + 0.5],
    ["zero", () => 0],
    ["past the end of Date", () => 9e15],
  ];

  it.each(brokenClocks)(
    "refuses a clock that %s before touching the database",
    async (_n, clock) => {
      const { db, log } = fakeDb();
      expect(await submitApplication(deps(db, { clock }), VALID)).toEqual({
        ok: false,
        code: "unavailable",
      });
      expect(log).toEqual([]);
    },
  );

  it.each([0, -1, 1.5, Number.NaN, 31_536_000_001])(
    "refuses a lifetime of %s before touching the database",
    async (ttlMs) => {
      const { db, log } = fakeDb();
      expect(await submitApplication(deps(db, { ttlMs }), VALID)).toEqual({
        ok: false,
        code: "unavailable",
      });
      expect(log).toEqual([]);
    },
  );

  it("refuses when the random source does not give sixteen bytes", async () => {
    const { db, log } = fakeDb();
    const result = await submitApplication(
      { ...deps(db), random: () => new Uint8Array(15) },
      VALID,
    );
    expect(result).toEqual({ ok: false, code: "unavailable" });
    expect(log).toEqual([]);
  });
});

describe("the writer, by its source", () => {
  const source = readFileSync(
    fileURLToPath(new URL("./application-intake.ts", import.meta.url)),
    "utf8",
  );
  const code = source
    .split("\n")
    .filter((line) => !/^\s*(\/\/|\*|\/\*\*)/.test(line))
    .join("\n");

  it("inserts collecting, in raw SQL, with no RETURNING and no builder", () => {
    expect(code).toContain("'collecting', ${createdAt}, ${expiresAt}");
    expect(code).not.toMatch(/\.returning\(/);
    expect(code).not.toMatch(/\.insert\(/);
    expect(code).not.toMatch(/\.select\(/);
  });

  it("mints its id with the register's shared helper", () => {
    expect(code).toContain('prefixedId("app_", deps.random)');
  });
});
