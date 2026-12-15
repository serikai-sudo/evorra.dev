import {
  auditEvents,
  operatorAccounts,
  tenantApplications,
  workspaces,
  type Database,
} from "@mcpshield/db";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { provisionWorkspace, type ProvisionResult } from "./admission-provisioning";

/**
 * Provisioning a workspace from a hand-approved application, with the register faked.
 *
 * The write against a real register, the real role and the real chain is proved by
 * `e2e/hosted-db/provisioning.spec.ts`. What is pinned here is the reasoning: who is refused and
 * in which order, that nothing below the role gate touches the register, and — through an ordered
 * log of everything the fake was asked to do — that the chain lock comes before the first read,
 * that the workspace, the application and the entry share one transaction, and that a refusal
 * decided after a statement ran rolls all of it back.
 */

const ADMIN = "admin@bank.example";
const APP = "app_AAAAAAAAAAAAAAAAAAAAAA";
const SLUG = "kaspi-bank";
const NAME = "Kaspi Bank JSC";
const NOW = 1_700_000_000_000;
const ALLOWLIST = `${ADMIN}, second@bank.example`;

const SOURCE = readFileSync(new URL("./admission-provisioning.ts", import.meta.url), "utf8");

type Row = Record<string, unknown>;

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

const ACCOUNTS = tableName(operatorAccounts);
const APPLICATIONS = tableName(tenantApplications);
const WORKSPACES = tableName(workspaces);
const EVENTS = tableName(auditEvents);

const DECIDED: Row = {
  state: "decided",
  decisionOutcome: "manual_approve",
  requestedWorkspaceSlug: SLUG,
  provisionedWorkspaceId: null,
  orgLegalName: NAME,
};

/** The statements of one successful provisioning, in the order the register must see them. */
const HAPPY_LOG = [
  "begin:serializable",
  "execute",
  "execute",
  "execute",
  `select:${ACCOUNTS}`,
  `select:${APPLICATIONS}`,
  `insert:${WORKSPACES}`,
  `update:${APPLICATIONS}`,
  // The appender takes the chain lock itself as well; on a lock this transaction holds already.
  "execute",
  `select:${EVENTS}`,
  "execute",
  `insert:${EVENTS}`,
  "commit",
];

type Fake = {
  readonly db: Database;
  readonly log: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
  readonly sets: Row[];
  readonly locks: string[];
};

class SqlError extends Error {
  public readonly code: string;

  public constructor(code: string) {
    super(`statement failed with the applicant's data in it (${code})`);
    this.code = code;
  }
}

/** Enough of drizzle for this writer and the appender, logging every statement in order. */
function fakeDb(
  options: {
    readonly account?: readonly Row[];
    readonly application?: readonly Row[];
    readonly updateReturns?: readonly Row[];
    readonly failAt?: string;
    readonly error?: Error;
  } = {},
): Fake {
  const queue: { table: string; rows: readonly Row[] }[] = [
    {
      table: ACCOUNTS,
      rows: options.account ?? [{ active: true, mfaRequired: true, roles: ["admin"] }],
    },
    { table: APPLICATIONS, rows: options.application ?? [DECIDED] },
    { table: EVENTS, rows: [] },
  ];
  const log: string[] = [];
  const inserts: { table: string; values: Row }[] = [];
  const sets: Row[] = [];
  const locks: string[] = [];

  const tx = {
    execute: () => {
      log.push("execute");
      return Promise.resolve({ rows: [{ ms: String(NOW + 7) }] });
    },
    select: () => ({
      from: (table: unknown) => {
        const name = tableName(table);
        log.push(`select:${name}`);
        const next = queue.shift();
        if (next?.table !== name) {
          throw new Error(`unexpected select on ${name}`);
        }
        const builder = {
          where: () => builder,
          orderBy: () => builder,
          limit: () => builder,
          for: (mode: string) => {
            locks.push(`${name}:${mode}`);
            return builder;
          },
          then: (resolve: (value: readonly Row[]) => unknown) =>
            Promise.resolve(next.rows).then(resolve),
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
    update: (table: unknown) => ({
      set: (values: Row) => {
        const name = tableName(table);
        log.push(`update:${name}`);
        sets.push(values);
        const builder = {
          where: () => builder,
          returning: () => Promise.resolve(options.updateReturns ?? [{ id: APP }]),
        };
        return builder;
      },
    }),
  };

  const db: object = {
    transaction: async (
      callback: (handle: unknown) => Promise<unknown>,
      config?: { readonly isolationLevel?: string },
    ): Promise<unknown> => {
      log.push(`begin:${config?.isolationLevel ?? "default"}`);
      try {
        const result = await callback(tx);
        log.push("commit");
        return result;
      } catch (error) {
        log.push("rollback");
        throw error;
      }
    },
  };
  return { db: db as Database, log, inserts, sets, locks };
}

function provision(
  fake: Fake,
  overrides: Record<string, unknown> = {},
  deps: { readonly clock?: () => number; readonly allowlist?: string | undefined } = {},
): Promise<ProvisionResult> {
  return provisionWorkspace(
    {
      db: fake.db,
      clock: deps.clock ?? (() => NOW),
      allowlist: "allowlist" in deps ? deps.allowlist : ALLOWLIST,
    },
    { applicationId: APP, actorSub: ADMIN, actorRoles: ["admin"], ...overrides },
  );
}

let stderr: string[];

beforeEach(() => {
  stderr = [];
  vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
    stderr.push(String(chunk));
    return true;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("provisionWorkspace", () => {
  it("creates the workspace, marks the application and appends the entry in one transaction", async () => {
    const fake = fakeDb();
    await expect(provision(fake)).resolves.toEqual({ ok: true, workspaceId: SLUG, already: false });
    expect(fake.log).toEqual(HAPPY_LOG);
    expect(fake.locks).toEqual([`${APPLICATIONS}:update`]);
    expect(fake.sets).toEqual([{ state: "provisioned", provisionedWorkspaceId: SLUG }]);
    expect(fake.inserts[0]).toEqual({ table: WORKSPACES, values: { id: SLUG, name: NAME } });

    const entry = fake.inserts[1];
    expect(entry?.table).toBe(EVENTS);
    expect(entry?.values["eventType"]).toBe("tenant_provisioned");
    expect(entry?.values["toolName"]).toBeNull();
    expect(entry?.values["sequenceNumber"]).toBe(1n);
    expect(entry?.values["occurredAt"]).toEqual(new Date(NOW));
    expect(stderr).toEqual([]);
  });

  it("writes the canonical spelling of the actor to the trail", async () => {
    const fake = fakeDb();
    await expect(provision(fake, { actorSub: "Admin@Bank.Example" })).resolves.toMatchObject({
      ok: true,
    });
    const payload = JSON.stringify(fake.inserts[1]?.values["payload"]);
    expect(payload).toContain(`\\"operatorSub\\":\\"${ADMIN}\\"`);
    expect(payload).toContain(`\\"applicationId\\":\\"${APP}\\"`);
    expect(payload).toContain(`\\"workspaceId\\":\\"${SLUG}\\"`);
  });

  it("refuses anybody who is not an admin on the list before touching the register", async () => {
    const cases: readonly [Record<string, unknown>, string | undefined][] = [
      [{ actorRoles: ["operator"] }, ALLOWLIST],
      [{ actorRoles: ["reviewer"] }, ALLOWLIST],
      [{ actorSub: "outsider@bank.example" }, ALLOWLIST],
      [{ actorSub: "" }, ALLOWLIST],
      [{}, undefined],
      [{}, ""],
      [{ actorRoles: [] }, ALLOWLIST],
      [{ actorSub: "admin@bank.example‮" }, ALLOWLIST],
    ];
    for (const [overrides, allowlist] of cases) {
      const fake = fakeDb();
      await expect(provision(fake, overrides, { allowlist })).resolves.toEqual({
        ok: false,
        code: "forbidden",
      });
      expect(fake.log, JSON.stringify(overrides)).toEqual([]);
    }
  });

  it("refuses an id that is not an application id, before touching the register", async () => {
    for (const applicationId of ["app_short", "APP_AAAAAAAAAAAAAAAAAAAAAA", 42, undefined]) {
      const fake = fakeDb();
      await expect(provision(fake, { applicationId })).resolves.toEqual({
        ok: false,
        code: "invalid_input",
      });
      expect(fake.log).toEqual([]);
    }
  });

  it("refuses an application that was never decided, without writing", async () => {
    for (const state of ["collecting", "submitted", "archived"]) {
      const fake = fakeDb({
        application: [{ ...DECIDED, state, decisionOutcome: null }],
      });
      await expect(provision(fake)).resolves.toEqual({ ok: false, code: "not_decided" });
      expect(fake.inserts).toEqual([]);
      expect(fake.sets).toEqual([]);
      expect(fake.log.at(-1)).toBe("commit");
    }
  });

  it("refuses an application approved by the policy or declined", async () => {
    for (const decisionOutcome of ["auto_approve", "manual_decline", "auto_decline"]) {
      const fake = fakeDb({ application: [{ ...DECIDED, decisionOutcome }] });
      await expect(provision(fake)).resolves.toEqual({ ok: false, code: "not_manual_approval" });
      expect(fake.inserts).toEqual([]);
      expect(fake.sets).toEqual([]);
    }
  });

  it("answers already for a provisioned application and writes nothing", async () => {
    const fake = fakeDb({
      application: [{ ...DECIDED, state: "provisioned", provisionedWorkspaceId: SLUG }],
    });
    await expect(provision(fake)).resolves.toEqual({ ok: true, workspaceId: SLUG, already: true });
    expect(fake.inserts).toEqual([]);
    expect(fake.sets).toEqual([]);
    expect(fake.log).not.toContain(`select:${EVENTS}`);
  });

  it("refuses an application that does not exist", async () => {
    const fake = fakeDb({ application: [] });
    await expect(provision(fake)).resolves.toEqual({ ok: false, code: "not_found" });
    expect(fake.inserts).toEqual([]);
  });

  it("refuses an actor the register no longer knows as an active, enrolled admin", async () => {
    for (const account of [
      [],
      [{ active: false, mfaRequired: true, roles: ["admin"] }],
      [{ active: true, mfaRequired: false, roles: ["admin"] }],
      [{ active: true, mfaRequired: true, roles: ["operator"] }],
      [{ active: true, mfaRequired: true, roles: "admin" }],
    ]) {
      const fake = fakeDb({ account });
      await expect(provision(fake)).resolves.toEqual({ ok: false, code: "forbidden" });
      expect(fake.log).not.toContain(`select:${APPLICATIONS}`);
      expect(fake.inserts).toEqual([]);
    }
  });

  it("answers slug_taken on a duplicate workspace and rolls back with no entry", async () => {
    const fake = fakeDb({ failAt: `insert:${WORKSPACES}`, error: new SqlError("23505") });
    await expect(provision(fake)).resolves.toEqual({ ok: false, code: "slug_taken" });
    expect(fake.log.at(-1)).toBe("rollback");
    expect(fake.log).not.toContain(`update:${APPLICATIONS}`);
    expect(fake.log).not.toContain(`insert:${EVENTS}`);
    expect(stderr).toEqual([]);
  });

  it("keeps any other failed workspace insert apart from slug_taken", async () => {
    const fake = fakeDb({ failAt: `insert:${WORKSPACES}`, error: new SqlError("23514") });
    await expect(provision(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log.at(-1)).toBe("rollback");
    expect(stderr).toEqual([
      `${JSON.stringify({ admission_unavailable: true, sqlstate: "23514" })}\n`,
    ]);
  });

  it("rolls back when the UPDATE touched no row, after the workspace was inserted", async () => {
    const fake = fakeDb({ updateReturns: [] });
    await expect(provision(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log).toContain(`insert:${WORKSPACES}`);
    expect(fake.log).not.toContain(`insert:${EVENTS}`);
    expect(fake.log.at(-1)).toBe("rollback");
  });

  it("rolls the workspace and the application back when the chain refuses the entry", async () => {
    const fake = fakeDb({ failAt: `insert:${EVENTS}`, error: new SqlError("40001") });
    await expect(provision(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log.slice(-2)).toEqual([`insert:${EVENTS}`, "rollback"]);
  });

  it("answers unavailable on a clock that is not one, without touching the register", async () => {
    for (const clock of [
      () => Number.NaN,
      () => -1,
      () => 1.5,
      () => 9e15,
      () => {
        throw new Error("clock");
      },
    ]) {
      const fake = fakeDb();
      await expect(provision(fake, {}, { clock })).resolves.toEqual({
        ok: false,
        code: "unavailable",
      });
      expect(fake.log).toEqual([]);
    }
  });

  it("puts only the SQLSTATE on stderr, never the statement or the applicant", async () => {
    const fake = fakeDb({ failAt: `insert:${WORKSPACES}`, error: new SqlError("XX000") });
    await provision(fake);
    expect(stderr.join("")).not.toMatch(/applicant|Kaspi|kaspi-bank|app_|admin@/u);
    expect(stderr).toEqual([
      `${JSON.stringify({ admission_unavailable: true, sqlstate: "XX000" })}\n`,
    ]);
  });

  it("answers in fixed codes, frozen", async () => {
    const result = await provision(fakeDb({ application: [] }));
    expect(Object.isFrozen(result)).toBe(true);
    expect(JSON.stringify(result)).toBe('{"ok":false,"code":"not_found"}');
  });
});

describe("provisionWorkspace, by its source", () => {
  const body = SOURCE.slice(SOURCE.indexOf("export async function provisionWorkspace"));

  it("takes the chain lock before anything else in the transaction", () => {
    const transaction = body.slice(body.indexOf("deps.db.transaction("));
    const first = transaction.indexOf("await ");
    expect(transaction.slice(first)).toMatch(/^await beginChainWrite\(tx\);/u);
  });

  it("canonicalises the actor and checks the list before opening the transaction", () => {
    expect(body.indexOf("canonicalSubject(")).toBeGreaterThan(0);
    expect(body.indexOf("canonicalSubject(")).toBeLessThan(body.indexOf("db.transaction("));
    expect(body.indexOf("configuredReviewer(")).toBeLessThan(body.indexOf("db.transaction("));
  });

  it("appends on the same transaction, never through a writer of its own", () => {
    expect(SOURCE).not.toMatch(/createOperatorAuditWriter|recordOperatorAction|console\./u);
    expect(SOURCE).toMatch(/createTransactionalAuditAppender\("operator"\)/u);
    expect(body).toMatch(/appendOperatorEvent\(\s*tx,/u);
  });

  it("throws, rather than returns, every refusal decided after a statement ran", () => {
    expect(body).toMatch(/"23505"\) \{\s*throw new PostWriteRefusal\(refused\("slug_taken"\)\)/u);
    expect(body).toMatch(
      /updated\.length !== 1\) \{\s*throw new PostWriteRefusal\(refused\("unavailable"\)\)/u,
    );
    expect(body).toMatch(/isolationLevel: "serializable"/u);
  });

  it("names the decision again in the UPDATE, and the provisioned workspace in the same statement", () => {
    const update = body.slice(body.indexOf(".update(tenantApplications)"));
    expect(update).toMatch(
      /\.set\(\{ state: "provisioned", provisionedWorkspaceId: workspaceId \}\)/u,
    );
    expect(update).toMatch(/eq\(tenantApplications\.state, "decided"\)/u);
    expect(update).toMatch(/eq\(tenantApplications\.decisionOutcome, "manual_approve"\)/u);
    expect(body.match(/\.update\(/gu)).toHaveLength(1);
    expect(body.match(/\.from\(tenantApplications\)/gu)).toHaveLength(1);
  });
});
