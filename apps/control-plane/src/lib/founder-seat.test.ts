import { auditEvents, policyVersions, type Database } from "@mcpshield/db";
import {
  createIdentityKeyPairFromKeys,
  decodeBase32,
  type IdentitySigner,
  type IdentityVerifier,
  type PasswordHashResult,
} from "@mcpshield/identity";
import { PgDialect } from "drizzle-orm/pg-core";
import type { SQL } from "drizzle-orm";
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { mintApplicationStatusToken } from "./application-status-token";
import { mintClaimTotpEnvelope, verifyClaimTotpEnvelope } from "./claim-totp";
import {
  ACCOUNT_EXISTS_STATE,
  FOUNDER_TOTP_DOMAIN,
  insideWindow,
  loadFounderSeat,
  mintFounderEnvelope,
  seatFounder,
  type SeatFounderDeps,
  type SeatFounderResult,
} from "./founder-seat";
import { CLAIM_TOTP_DOMAIN } from "./claim-totp";
import { INITIAL_REQUIREMENT } from "./initial-policy";

/**
 * Seating the first operator from the status link, with the register faked.
 *
 * The seat against a real PostgreSQL, the real `0020` functions and the real chain is proved by
 * `e2e/hosted-db/founder-seat.spec.ts`. What is pinned here is the reasoning: which refusal comes
 * first, that nothing expensive and nothing written happens before every check has passed, and,
 * through an ordered log of the statements the fake was asked to run, that the chain lock comes
 * before the seat, the seat before the policy and the record, and that a refusal decided after the
 * seat rolls everything back.
 */

const APP = "app_AAAAAAAAAAAAAAAAAAAAAA";
const OTHER_APP = "app_BBBBBBBBBBBBBBBBBBBBBB";
const SUB = "founder@kaspi-e2e.example";
const WORKSPACE = "kaspi-founder";
const NOW = 1_700_000_000_000;
const WINDOW = 604_800_000;
const DECIDED = new Date(NOW - 60_000);
const PASSWORD = "a long enough password";

const SOURCE = readFileSync(new URL("./founder-seat.ts", import.meta.url), "utf8");
const DIALECT = new PgDialect();

function keys(): { readonly signer: IdentitySigner; readonly verifier: IdentityVerifier } {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const pair = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
  if (!pair.ok) throw new Error(pair.code);
  return { signer: pair.signer, verifier: pair.verifier };
}

const KEY = keys();

/** The code an authenticator would show, from RFC 6238 rather than from the code under test. */
function totpCodeFor(secretBase32: string, nowMs: number): string {
  const secret = decodeBase32(secretBase32);
  if (secret === undefined) throw new Error("not base32");
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1_000 / 30)));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7f_ff_ff_ff) % 1_000_000).padStart(6, "0");
}

function fixedRandom(byte: number): (bytes: number) => Uint8Array {
  return (bytes) => new Uint8Array(bytes).fill(byte);
}

function statusToken(applicationId = APP): string {
  const minted = mintApplicationStatusToken({ applicationId, signer: KEY.signer });
  if (!minted.ok) throw new Error("not minted");
  return minted.token;
}

function enrolment(overrides: { readonly sub?: string; readonly applicationId?: string } = {}): {
  readonly secret: string;
  readonly envelope: string;
} {
  const minted = mintFounderEnvelope({
    sub: overrides.sub ?? SUB,
    applicationId: overrides.applicationId ?? APP,
    now: NOW,
    signer: KEY.signer,
    random: fixedRandom(5),
  });
  if (!minted.ok) throw new Error("not minted");
  return { secret: minted.secret, envelope: minted.envelope };
}

type Row = Record<string, unknown>;

function tableName(table: unknown): string {
  for (const symbol of Object.getOwnPropertySymbols(table)) {
    if (symbol.description?.includes("Name") === true) {
      const value: unknown = (table as Record<symbol, unknown>)[symbol];
      if (typeof value === "string") return value;
    }
  }
  throw new Error("not a table");
}

const EVENTS = tableName(auditEvents);
const POLICIES = tableName(policyVersions);

/** What a statement is, by its text: the log reads as the transaction's script. */
function label(text: string): string {
  if (text.includes("evorra_founder_candidate")) return "candidate";
  if (text.includes("evorra_seat_founder")) return "seat";
  if (text.includes("set_config('evorra.workspace_id'")) return "workspace_guc";
  if (text.includes("set local role evorra_workspace")) return "role:workspace";
  if (text.includes("set local role evorra_founder")) return "role:founder";
  if (text.includes("SET LOCAL lock_timeout")) return "lock_timeout";
  if (text.includes("SET LOCAL statement_timeout")) return "statement_timeout";
  if (text.includes("LOCK TABLE")) return "chain_lock";
  return "other";
}

class SqlError extends Error {
  public readonly code: string;

  public constructor(code: string) {
    super(`statement failed with ${SUB} in it (${code})`);
    this.code = code;
  }
}

type Fake = {
  readonly db: Database;
  readonly log: string[];
  readonly seatParams: unknown[][];
  readonly inserts: { readonly table: string; readonly values: Row }[];
};

function fakeDb(
  options: {
    readonly candidate?: readonly Row[];
    readonly candidateThrows?: boolean;
    readonly seat?: readonly Row[];
    readonly seatError?: Error;
    readonly failAt?: string;
  } = {},
): Fake {
  const log: string[] = [];
  const seatParams: unknown[][] = [];
  const inserts: { table: string; values: Row }[] = [];
  const candidate = options.candidate ?? [
    { sub: SUB, workspace_id: WORKSPACE, decided_at: DECIDED },
  ];
  const seat = options.seat ?? [{ seated_sub: SUB, seated_workspace: WORKSPACE }];

  function execute(query: SQL): Promise<{ rows: readonly Row[] }> {
    const rendered = DIALECT.sqlToQuery(query);
    const what = label(rendered.sql);
    log.push(what);
    if (what === "candidate") {
      return options.candidateThrows === true
        ? Promise.reject(new SqlError("57P01"))
        : Promise.resolve({ rows: candidate });
    }
    if (what === "seat") {
      seatParams.push(rendered.params);
      return options.seatError === undefined
        ? Promise.resolve({ rows: seat })
        : Promise.reject(options.seatError);
    }
    return Promise.resolve({ rows: [{ ms: String(NOW + 7) }] });
  }

  const tx = {
    execute,
    select: () => ({
      from: (table: unknown) => {
        const name = tableName(table);
        log.push(`select:${name}`);
        const builder = {
          where: () => builder,
          orderBy: () => builder,
          limit: () => builder,
          for: () => builder,
          then: (resolve: (value: readonly Row[]) => unknown) => Promise.resolve([]).then(resolve),
        };
        return builder;
      },
    }),
    insert: (table: unknown) => ({
      values: (values: Row) => {
        const name = tableName(table);
        log.push(`insert:${name}`);
        if (options.failAt === `insert:${name}`) {
          return Promise.reject(new SqlError("40001"));
        }
        inserts.push({ table: name, values });
        return Promise.resolve(undefined);
      },
    }),
  };

  const db: object = {
    execute,
    transaction: async (callback: (handle: unknown) => Promise<unknown>): Promise<unknown> => {
      log.push("begin");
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
  return { db: db as Database, log, seatParams, inserts };
}

const cheapHash = (password: unknown): PasswordHashResult =>
  typeof password === "string" && password.length >= 12
    ? {
        ok: true,
        encoded: `scrypt$1024$8$1$c2FsdA$${createHash("sha256").update(password).digest("base64url")}`,
      }
    : { ok: false, code: "invalid_password" };

const secrets = {
  wrap: (secretBase32: unknown, account: unknown) => ({
    ok: true as const,
    wrapped: new Uint8Array(Buffer.from(`wrapped:${String(secretBase32)}:${String(account)}`)),
  }),
  unwrap: () => ({ ok: false as const, code: "crypto_failed" as const }),
};

function deps(fake: Fake, overrides: Partial<SeatFounderDeps> = {}): SeatFounderDeps {
  return {
    db: fake.db,
    clock: () => NOW,
    verifier: KEY.verifier,
    secrets,
    windowMs: WINDOW,
    hashPassword: cheapHash,
    ...overrides,
  };
}

async function seat(
  fake: Fake,
  input: Partial<Parameters<typeof seatFounder>[1]> = {},
  overrides: Partial<SeatFounderDeps> = {},
): Promise<SeatFounderResult> {
  const enrolled = enrolment();
  return seatFounder(deps(fake, overrides), {
    token: statusToken(),
    password: PASSWORD,
    totpCode: totpCodeFor(enrolled.secret, NOW),
    envelope: enrolled.envelope,
    ...input,
  });
}

/** The statements of one successful seat, in the order the register must see them. */
const HAPPY_LOG = [
  "candidate",
  "begin",
  "workspace_guc",
  "role:workspace",
  "lock_timeout",
  "statement_timeout",
  "chain_lock",
  "role:founder",
  "seat",
  "role:workspace",
  `insert:${POLICIES}`,
  // The appender takes the chain lock itself as well, on a lock this transaction already holds.
  "chain_lock",
  `select:${EVENTS}`,
  "other",
  `insert:${EVENTS}`,
  "commit",
];

describe("seatFounder", () => {
  it("seats the applicant: lock, seat, policy and record in one transaction, in that order", async () => {
    const fake = fakeDb();
    expect(await seat(fake)).toEqual({ ok: true, sub: SUB, workspaceId: WORKSPACE });
    expect(fake.log).toEqual(HAPPY_LOG);

    const [params] = fake.seatParams;
    expect(params?.[0]).toBe(APP);
    expect(String(params?.[1])).toMatch(/^scrypt\$/u);
    expect(Buffer.isBuffer(params?.[2])).toBe(true);
    expect(String(params?.[2])).toBe(`wrapped:${enrolment().secret}:${SUB}`);
    // The window is passed into the lock, not only checked before it.
    expect(params?.[3]).toBe(new Date(NOW - WINDOW).toISOString());

    const policy = fake.inserts.find((insert) => insert.table === POLICIES)?.values;
    expect(policy?.["versionNumber"]).toBe(1n);
    expect(policy?.["authorSub"]).toBe(SUB);
    expect(policy?.["requirementText"]).toBe(INITIAL_REQUIREMENT);

    const event = fake.inserts.find((insert) => insert.table === EVENTS)?.values;
    expect(event?.["eventType"]).toBe("operator_activated");
    const payload = DIALECT.sqlToQuery(event?.["payload"] as SQL).params[0];
    expect(JSON.parse(String(payload))).toMatchObject({
      kind: "operator_activated",
      operatorSub: SUB,
      subjectSub: SUB,
      roles: ["admin"],
      outcome: "success",
    });
    expect(String(payload)).not.toContain(PASSWORD);
  });

  it("refuses a token that is not ours before asking the register anything", async () => {
    for (const token of [undefined, "", "x.y", 42, `${statusToken()}x`]) {
      const fake = fakeDb();
      expect(await seat(fake, { token }), String(token)).toEqual({
        ok: false,
        code: "invalid_link",
      });
      expect(fake.log).toEqual([]);
    }
    const other = keys();
    const foreign = mintApplicationStatusToken({ applicationId: APP, signer: other.signer });
    const fake = fakeDb();
    expect(await seat(fake, { token: foreign.ok ? foreign.token : "" })).toEqual({
      ok: false,
      code: "invalid_link",
    });
    expect(fake.log).toEqual([]);
  });

  it("refuses when the seat is not open, without opening a transaction", async () => {
    const fake = fakeDb({ candidate: [] });
    expect(await seat(fake)).toEqual({ ok: false, code: "not_available" });
    expect(fake.log).toEqual(["candidate"]);
    for (const row of [
      { sub: "", workspace_id: WORKSPACE, decided_at: DECIDED },
      { sub: SUB, workspace_id: WORKSPACE, decided_at: "not an instant" },
      { sub: SUB, workspace_id: "Not A Slug", decided_at: DECIDED },
      { sub: SUB, workspace_id: WORKSPACE, decided_at: "yesterday" },
    ]) {
      const odd = fakeDb({ candidate: [row] });
      expect(await seat(odd), JSON.stringify(row)).toEqual({ ok: false, code: "not_available" });
      expect(odd.log).toEqual(["candidate"]);
    }
  });

  it("reads the decision instant as the driver returns it, text or Date", async () => {
    const asText = fakeDb({
      candidate: [{ sub: SUB, workspace_id: WORKSPACE, decided_at: "2023-11-14 22:12:20.000+00" }],
    });
    expect(await seat(asText)).toEqual({ ok: true, sub: SUB, workspaceId: WORKSPACE });
  });

  it("refuses once the window has closed, at its exact edge", async () => {
    const edge = fakeDb({
      candidate: [{ sub: SUB, workspace_id: WORKSPACE, decided_at: new Date(NOW - WINDOW) }],
    });
    expect(await seat(edge)).toEqual({ ok: false, code: "expired" });
    expect(edge.log).toEqual(["candidate"]);
    const inside = fakeDb({
      candidate: [{ sub: SUB, workspace_id: WORKSPACE, decided_at: new Date(NOW - WINDOW + 1) }],
    });
    expect((await seat(inside)).ok).toBe(true);
    expect(insideWindow(new Date(NOW - WINDOW), WINDOW, NOW)).toBe(false);
    expect(insideWindow(new Date(NOW - WINDOW + 1), WINDOW, NOW)).toBe(true);
  });

  it("refuses an envelope minted for another application, another address or another flow", async () => {
    const forOther = enrolment({ applicationId: OTHER_APP });
    const forSomeone = enrolment({ sub: "someone@kaspi-e2e.example" });
    const asClaim = mintClaimTotpEnvelope({
      sub: SUB,
      tokenHash: "a".repeat(64),
      now: NOW,
      signer: KEY.signer,
      random: fixedRandom(5),
    });
    for (const envelope of [
      forOther.envelope,
      forSomeone.envelope,
      asClaim.ok ? asClaim.envelope : "",
      undefined,
      "",
    ]) {
      const fake = fakeDb();
      const result = await seat(fake, {
        envelope,
        totpCode: totpCodeFor(forOther.secret, NOW),
      });
      expect(result).toEqual({ ok: false, code: "invalid_enrollment" });
      expect(fake.log).toEqual(["candidate"]);
    }
    // And the other way round: a founder envelope is not a claim enrolment.
    expect(
      verifyClaimTotpEnvelope(enrolment().envelope, {
        expectedSub: SUB,
        expectedTokenHash: "a".repeat(64),
        now: NOW,
        verifier: KEY.verifier,
      }),
    ).toEqual({ ok: false });
    expect(FOUNDER_TOTP_DOMAIN.startsWith(CLAIM_TOTP_DOMAIN)).toBe(false);
    expect(CLAIM_TOTP_DOMAIN.startsWith(FOUNDER_TOTP_DOMAIN)).toBe(false);
  });

  it("refuses a lapsed envelope", async () => {
    const fake = fakeDb();
    const later = NOW + 900_000;
    const enrolled = enrolment();
    expect(
      await seat(
        fake,
        { totpCode: totpCodeFor(enrolled.secret, later) },
        { clock: () => later, windowMs: WINDOW },
      ),
    ).toEqual({ ok: false, code: "invalid_enrollment" });
  });

  it("checks the code, then the password, and spends scrypt only after both", async () => {
    let hashed = 0;
    const counting = (password: unknown): PasswordHashResult => {
      hashed += 1;
      return cheapHash(password);
    };
    for (const totpCode of ["000000", "12345", "abcdef", undefined, 123456]) {
      const fake = fakeDb();
      const result = await seat(fake, { totpCode }, { hashPassword: counting });
      if (result.ok) continue; // "000000" can, one time in a million, be the right code.
      expect(result).toEqual({ ok: false, code: "totp_mismatch" });
      expect(fake.log).toEqual(["candidate"]);
    }
    for (const password of ["short", "", undefined, "x".repeat(1_025), 12345678901234]) {
      const fake = fakeDb();
      expect(await seat(fake, { password }, { hashPassword: counting })).toEqual({
        ok: false,
        code: "weak_password",
      });
      expect(fake.log).toEqual(["candidate"]);
    }
    expect(hashed).toBe(0);
  });

  it("refuses rather than seats when hashing or wrapping fails", async () => {
    const failingHash = fakeDb();
    expect(
      await seat(failingHash, {}, { hashPassword: () => ({ ok: false, code: "crypto_failed" }) }),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(failingHash.log).toEqual(["candidate"]);
    const failingWrap = fakeDb();
    expect(
      await seat(
        failingWrap,
        {},
        {
          secrets: {
            wrap: () => ({ ok: false, code: "crypto_failed" }),
            unwrap: secrets.unwrap,
          },
        },
      ),
    ).toEqual({ ok: false, code: "unavailable" });
    expect(failingWrap.log).toEqual(["candidate"]);
  });

  it("writes nothing when the seat function finds the seat taken under its lock", async () => {
    const fake = fakeDb({ seat: [] });
    expect(await seat(fake)).toEqual({ ok: false, code: "not_available" });
    expect(fake.inserts).toEqual([]);
    expect(fake.log.slice(-3)).toEqual(["role:founder", "seat", "commit"]);
  });

  it("rolls the seat back when the function seated something other than what was checked", async () => {
    for (const row of [
      { seated_sub: "someone@kaspi-e2e.example", seated_workspace: WORKSPACE },
      { seated_sub: SUB, seated_workspace: "another-workspace" },
      { seated_sub: 7, seated_workspace: WORKSPACE },
    ]) {
      const fake = fakeDb({ seat: [row] });
      expect(await seat(fake), JSON.stringify(row)).toEqual({ ok: false, code: "unavailable" });
      expect(fake.log.at(-1)).toBe("rollback");
      expect(fake.inserts).toEqual([]);
    }
  });

  it("answers account_exists for the function's own SQLSTATE, and rolls back", async () => {
    const fake = fakeDb({ seatError: new SqlError(ACCOUNT_EXISTS_STATE) });
    expect(await seat(fake)).toEqual({ ok: false, code: "account_exists" });
    expect(fake.log.at(-1)).toBe("rollback");
  });

  it("rolls the seat back when the policy or the record cannot be written", async () => {
    for (const failAt of [`insert:${POLICIES}`, `insert:${EVENTS}`]) {
      const fake = fakeDb({ failAt });
      expect(await seat(fake), failAt).toEqual({ ok: false, code: "unavailable" });
      expect(fake.log.at(-1)).toBe("rollback");
    }
  });

  it("is unavailable, never a crash, when the register or the clock fails", async () => {
    const down = fakeDb({ candidateThrows: true });
    expect(await seat(down)).toEqual({ ok: false, code: "unavailable" });
    expect(down.log).toEqual(["candidate"]);
    for (const clock of [() => Number.NaN, () => -1, () => 1.5]) {
      const fake = fakeDb();
      expect(await seat(fake, {}, { clock })).toEqual({ ok: false, code: "unavailable" });
      expect(fake.log).toEqual([]);
    }
    const throwing = fakeDb();
    expect(
      await seat(
        throwing,
        {},
        {
          clock: () => {
            throw new Error("no clock");
          },
        },
      ),
    ).toEqual({ ok: false, code: "unavailable" });
  });

  it("refusals carry a code and nothing else", async () => {
    const refusals = [
      await seat(fakeDb(), { token: "" }),
      await seat(fakeDb({ candidate: [] })),
      await seat(fakeDb(), { password: "short" }),
      await seat(fakeDb({ seatError: new SqlError("23505") })),
    ];
    for (const refusal of refusals) {
      expect(Object.keys(refusal).sort()).toEqual(["code", "ok"]);
      expect(JSON.stringify(refusal)).not.toContain(SUB);
      expect(JSON.stringify(refusal)).not.toContain(PASSWORD);
    }
  });

  it("logs nothing and runs scrypt and the wrapping before the transaction opens", () => {
    expect(SOURCE).not.toMatch(/console\.|process\.stderr|process\.stdout/u);
    const body = SOURCE.slice(SOURCE.indexOf("export async function seatFounder("));
    const transaction = body.indexOf("deps.db.transaction(");
    expect(body.indexOf("scryptPassword)(input.password)")).toBeLessThan(transaction);
    expect(body.indexOf("deps.secrets.wrap(")).toBeLessThan(transaction);
    expect(body.indexOf("enrolment.verify(")).toBeLessThan(body.indexOf("verifyTotp("));
    expect(body.indexOf("verifyTotp(")).toBeLessThan(body.indexOf("passwordSchema.safeParse("));
    expect(body).toContain("throw new PostWriteRefusal(");
  });
});

describe("loadFounderSeat", () => {
  const base = {
    signer: KEY.signer,
    verifier: KEY.verifier,
    windowMs: WINDOW,
    clock: () => NOW,
    random: fixedRandom(9),
  };

  it("offers a seed bound to this address and this application when the seat is open", async () => {
    const fake = fakeDb();
    const view = await loadFounderSeat(statusToken(), { ...base, db: fake.db });
    expect(view.kind).toBe("open");
    if (view.kind !== "open") return;
    expect(view.workspaceId).toBe(WORKSPACE);
    expect(JSON.stringify(view)).not.toContain(SUB);
    expect(view.secret).toMatch(/^[A-Z2-7]{32}$/u);
    // The seed the page shows is the one the writer later accepts.
    const sealed = fakeDb();
    expect(
      await seatFounder(deps(sealed), {
        token: statusToken(),
        password: PASSWORD,
        totpCode: totpCodeFor(view.secret, NOW),
        envelope: view.envelope,
      }),
    ).toEqual({ ok: true, sub: SUB, workspaceId: WORKSPACE });
    expect(fake.log).toEqual(["candidate"]);
  });

  it("is disabled without keys, a database or a readable window, and asks nothing", async () => {
    const fake = fakeDb();
    for (const missing of [
      { signer: undefined },
      { verifier: undefined },
      { db: undefined },
      { windowMs: undefined },
    ]) {
      expect(
        await loadFounderSeat(statusToken(), { ...base, db: fake.db, ...missing }),
        JSON.stringify(Object.keys(missing)),
      ).toEqual({ kind: "disabled" });
    }
    expect(await loadFounderSeat("not.a-token", { ...base, db: fake.db })).toEqual({
      kind: "disabled",
    });
    expect(fake.log).toEqual([]);
  });

  it("says taken, closed or unavailable from the register's answer", async () => {
    expect(
      await loadFounderSeat(statusToken(), { ...base, db: fakeDb({ candidate: [] }).db }),
    ).toEqual({ kind: "taken" });
    const old = fakeDb({
      candidate: [{ sub: SUB, workspace_id: WORKSPACE, decided_at: new Date(NOW - WINDOW) }],
    });
    expect(await loadFounderSeat(statusToken(), { ...base, db: old.db })).toEqual({
      kind: "window_closed",
    });
    expect(
      await loadFounderSeat(statusToken(), { ...base, db: fakeDb({ candidateThrows: true }).db }),
    ).toEqual({ kind: "unavailable" });
  });
});
