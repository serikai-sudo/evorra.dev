import { operatorAccounts, tenantApplications, type Database } from "@mcpshield/db";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  isAdmissionAdmin,
  isAdmissionReviewer,
  onReviewerList,
  recordManualDecision,
  type ManualDecisionResult,
} from "./admissions";
import type { OperatorSession } from "./session";

/**
 * Deciding an application by hand, with the register faked.
 *
 * The write itself is proved against a real register by `e2e/hosted-db/admissions.spec.ts`. What
 * is pinned here is the reasoning: who is refused and in which order, that nothing below the role
 * gate touches the register, and — through an ordered log of everything the fake was asked to do —
 * that the account is re-read and the application locked before the UPDATE, that the UPDATE names
 * `state = 'collecting'` and its row count is checked, and that the log line follows the commit.
 */

const ADMIN = "admin@bank.example";
const APP = "app_AAAAAAAAAAAAAAAAAAAAAA";
const NOW = 1_700_000_000_000;
const ALLOWLIST = `${ADMIN}, second@bank.example`;

const SOURCE = readFileSync(new URL("./admissions.ts", import.meta.url), "utf8");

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

type Answer = { readonly table: string; readonly rows: readonly Row[] };

type Fake = {
  readonly db: Database;
  readonly log: string[];
  readonly sets: Row[];
  readonly locks: string[];
};

/** Enough of drizzle for this writer, logging every statement in order. */
function fakeDb(options: {
  readonly account?: readonly Row[];
  readonly application?: readonly Row[];
  readonly updateReturns?: readonly Row[];
  readonly failAt?: string;
  readonly error?: Error;
}): Fake {
  const queue: Answer[] = [
    {
      table: ACCOUNTS,
      rows: options.account ?? [{ active: true, mfaRequired: true, roles: ["admin"] }],
    },
    { table: APPLICATIONS, rows: options.application ?? [{ state: "collecting" }] },
  ];
  const log: string[] = [];
  const sets: Row[] = [];
  const locks: string[] = [];

  const tx = {
    execute: () => {
      log.push("execute");
      return Promise.resolve({ rows: [] });
    },
    select: () => ({
      from: (table: unknown) => {
        const name = tableName(table);
        log.push(`select:${name}`);
        if (options.failAt === `select:${name}`) {
          throw options.error ?? new Error("select failed");
        }
        const next = queue.shift();
        if (next?.table !== name) {
          throw new Error(`unexpected select on ${name}`);
        }
        const builder = {
          where: () => builder,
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
    update: (table: unknown) => ({
      set: (values: Row) => {
        const name = tableName(table);
        log.push(`update:${name}`);
        sets.push(values);
        const builder = {
          where: () => builder,
          returning: () =>
            options.failAt === `update:${name}`
              ? Promise.reject(options.error ?? new Error("update failed"))
              : Promise.resolve(options.updateReturns ?? [{ id: APP }]),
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
  return { db: db as Database, log, sets, locks };
}

const BASE = {
  applicationId: APP,
  outcome: "manual_approve",
  actorSub: ADMIN,
  actorRoles: ["admin"],
  note: "Known client of the bank; verified by phone.",
} as const;

function decide(
  fake: Fake,
  overrides: Record<string, unknown> = {},
  deps: { readonly clock?: () => number; readonly allowlist?: string | undefined } = {},
): Promise<ManualDecisionResult> {
  return recordManualDecision(
    {
      db: fake.db,
      clock: deps.clock ?? (() => NOW),
      allowlist: "allowlist" in deps ? deps.allowlist : ALLOWLIST,
    },
    { ...BASE, ...overrides },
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

describe("recordManualDecision", () => {
  it("approves: re-reads the actor, locks the row, writes three columns, then logs", async () => {
    const fake = fakeDb({});
    const result = await decide(fake);
    expect(result).toEqual({ ok: true, decidedAt: new Date(NOW) });
    expect(Object.isFrozen(result)).toBe(true);
    expect(fake.log).toEqual([
      "begin:serializable",
      "execute",
      "execute",
      `select:${ACCOUNTS}`,
      `select:${APPLICATIONS}`,
      `update:${APPLICATIONS}`,
      "commit",
    ]);
    expect(fake.locks).toEqual([`${APPLICATIONS}:update`]);
    expect(fake.sets).toEqual([
      { state: "decided", decisionOutcome: "manual_approve", decidedAt: new Date(NOW) },
    ]);
    expect(stderr).toHaveLength(1);
    expect(JSON.parse(stderr[0] ?? "")).toEqual({
      admission_manual_decision: true,
      application_id: APP,
      outcome: "manual_approve",
      actor_sub: ADMIN,
      note: BASE.note,
    });
  });

  it("declines the same way", async () => {
    const fake = fakeDb({});
    await expect(decide(fake, { outcome: "manual_decline" })).resolves.toMatchObject({
      ok: true,
    });
    expect(fake.sets).toEqual([
      { state: "decided", decisionOutcome: "manual_decline", decidedAt: new Date(NOW) },
    ]);
  });

  it("cuts the note to 256 characters on the log line", async () => {
    const fake = fakeDb({});
    await decide(fake, { note: "x".repeat(1024) });
    const line = JSON.parse(stderr[0] ?? "") as { note: string };
    expect(line.note).toHaveLength(256);
  });

  it.each([
    ["not an admin", { actorRoles: ["operator"] }, ALLOWLIST],
    ["a reviewer", { actorRoles: ["reviewer"] }, ALLOWLIST],
    ["not on the list", { actorSub: "other@bank.example" }, ALLOWLIST],
    ["an empty list", {}, ""],
    ["no list at all", {}, undefined],
    ["no actor", { actorSub: "" }, ALLOWLIST],
    ["roles that are not roles", { actorRoles: ["root"] }, ALLOWLIST],
    ["roles missing", { actorRoles: undefined }, ALLOWLIST],
  ])("refuses %s before touching the register", async (_name, overrides, allowlist) => {
    const fake = fakeDb({});
    await expect(decide(fake, overrides, { allowlist })).resolves.toEqual({
      ok: false,
      code: "forbidden",
    });
    expect(fake.log).toEqual([]);
    expect(stderr).toEqual([]);
  });

  it.each([
    ["an account that is gone", []],
    ["an inactive account", [{ active: false, mfaRequired: true, roles: ["admin"] }]],
    ["an account without MFA", [{ active: true, mfaRequired: false, roles: ["admin"] }]],
    ["an account no longer admin", [{ active: true, mfaRequired: true, roles: ["operator"] }]],
  ])("refuses %s as the register knows it now", async (_name, account) => {
    const fake = fakeDb({ account });
    await expect(decide(fake)).resolves.toEqual({ ok: false, code: "forbidden" });
    expect(fake.log).not.toContain(`select:${APPLICATIONS}`);
    expect(fake.sets).toEqual([]);
  });

  it.each([
    ["an id of the wrong shape", { applicationId: "app_short" }],
    ["no id", { applicationId: null }],
    ["an outcome that is automatic", { outcome: "auto_approve" }],
    ["an unknown outcome", { outcome: "approve" }],
    ["an empty note", { note: "" }],
    ["a blank note", { note: "   " }],
    ["a note too long", { note: "x".repeat(1025) }],
    ["a note with bidi controls", { note: "fine‮enif" }],
    ["a note with a NUL", { note: "a\u0000b" }],
    ["no note", { note: null }],
  ])("refuses %s as invalid input, before the register", async (_name, overrides) => {
    const fake = fakeDb({});
    await expect(decide(fake, overrides)).resolves.toEqual({ ok: false, code: "invalid_input" });
    expect(fake.log).toEqual([]);
  });

  it("refuses an application that does not exist", async () => {
    const fake = fakeDb({ application: [] });
    await expect(decide(fake)).resolves.toEqual({ ok: false, code: "not_found" });
    expect(fake.sets).toEqual([]);
  });

  it.each([
    ["decided", "already_decided"],
    ["provisioned", "already_decided"],
    ["submitted", "not_collecting"],
    ["archived", "not_collecting"],
  ])("refuses an application that is %s", async (state, code) => {
    const fake = fakeDb({ application: [{ state }] });
    await expect(decide(fake)).resolves.toEqual({ ok: false, code });
    expect(fake.sets).toEqual([]);
    expect(stderr).toEqual([]);
  });

  it("rolls back when the UPDATE touched no row, and logs nothing", async () => {
    const fake = fakeDb({ updateReturns: [] });
    await expect(decide(fake)).resolves.toEqual({ ok: false, code: "already_decided" });
    expect(fake.log.at(-1)).toBe("rollback");
    expect(stderr).toEqual([]);
  });

  it("answers unavailable on a failed statement, with only the SQLSTATE on stderr", async () => {
    const error = Object.assign(new Error(`update failed for ${APP} and ${ADMIN}`), {
      code: "40001",
    });
    const fake = fakeDb({ failAt: `update:${APPLICATIONS}`, error });
    await expect(decide(fake)).resolves.toEqual({ ok: false, code: "unavailable" });
    expect(fake.log.at(-1)).toBe("rollback");
    expect(stderr).toEqual([
      `${JSON.stringify({ admission_unavailable: true, sqlstate: "40001" })}\n`,
    ]);
  });

  it.each([
    [
      "a throwing clock",
      () => {
        throw new Error("clock");
      },
    ],
    ["a fractional clock", () => 1.5],
    ["a clock out of range", () => 9e15],
    ["NaN", () => Number.NaN],
  ])("answers unavailable for %s, before the register", async (_name, clock) => {
    const fake = fakeDb({});
    await expect(decide(fake, {}, { clock })).resolves.toEqual({
      ok: false,
      code: "unavailable",
    });
    expect(fake.log).toEqual([]);
  });

  it("names state = 'collecting' in the UPDATE and checks the row count", () => {
    const update = SOURCE.slice(SOURCE.indexOf(".update(tenantApplications)"));
    expect(update).toMatch(/eq\(tenantApplications\.state, "collecting"\)/u);
    expect(update).toMatch(/updated\.length !== 1[\s\S]{0,80}throw new PostWriteRefusal/u);
    expect(SOURCE).toMatch(/isolationLevel: "serializable"/u);
  });

  it("writes no audit event and no evidence", () => {
    expect(SOURCE).not.toMatch(/@mcpshield\/audit|@mcpshield\/evidence|buildOperatorEvent/u);
  });
});

describe("who may open and decide", () => {
  const session = (role: "admin" | "operator" | "reviewer", sub = ADMIN): OperatorSession => ({
    workspaceId: "bank",
    workspaceName: "Bank",
    sub,
    email: sub,
    roles: [role],
    role,
  });

  it("needs the list on top of the role", () => {
    expect(isAdmissionReviewer(session("operator"), ALLOWLIST)).toBe(true);
    expect(isAdmissionReviewer(session("admin"), ALLOWLIST)).toBe(true);
    expect(isAdmissionReviewer(session("reviewer"), ALLOWLIST)).toBe(false);
    expect(isAdmissionReviewer(session("admin", "tenant@other.example"), ALLOWLIST)).toBe(false);
    expect(isAdmissionAdmin(session("operator"), ALLOWLIST)).toBe(false);
    expect(isAdmissionAdmin(session("admin"), ALLOWLIST)).toBe(true);
  });

  it("is closed for everybody when the list is empty or unset", () => {
    for (const list of ["", undefined, " , "]) {
      expect(isAdmissionReviewer(session("admin"), list)).toBe(false);
      expect(isAdmissionAdmin(session("admin"), list)).toBe(false);
    }
  });

  it("never puts an empty address on a list", () => {
    expect(onReviewerList("", "")).toBe(false);
    expect(onReviewerList("", ",")).toBe(false);
  });
});
