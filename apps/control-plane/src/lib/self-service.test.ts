import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import type { OperatorAccount } from "./operator-accounts";
import {
  domainAllowed,
  GOOGLE_PASSWORD_MARKER,
  provisionSelfServiceAccount,
  SELF_SERVICE_ROLES,
} from "./self-service";

/**
 * The one decision hosted mode adds to the register, on a fake of the two drizzle calls it makes.
 * The write itself is proved on a real register in `self-service.integration.test.ts`; what is
 * pinned here is the reasoning — above all that an operator's row is never touched and never
 * signed in by Google — and the shape of the row a sign-up creates.
 */

type FakeDatabase = Parameters<typeof provisionSelfServiceAccount>[0];
type Inserted = Record<string, unknown>;

const SCRYPT = "scrypt$16384$8$1$c2FsdA$aGFzaA";

/** An operator as the seed script or an invite creates one. */
const OPERATOR: OperatorAccount = {
  sub: "officer@bank.example",
  email: "officer@bank.example",
  passwordHash: SCRYPT,
  totpSecret: new Uint8Array(60),
  provider: "password",
  mfaRequired: true,
  roles: ["operator"],
  active: true,
};

function dbFor(
  options: {
    readonly existing?: OperatorAccount;
    readonly selectFails?: boolean;
    readonly fail?: unknown;
  } = {},
): { readonly db: FakeDatabase; readonly rows: Inserted[]; readonly reads: () => number } {
  const rows: Inserted[] = [];
  let reads = 0;
  const db = {
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () => {
            reads += 1;
            if (options.selectFails === true) {
              return Promise.resolve().then((): never => {
                throw new Error("select failed");
              });
            }
            return Promise.resolve(options.existing === undefined ? [] : [options.existing]);
          },
        }),
      }),
    }),
    insert: () => ({
      values: (values: Inserted) => {
        if (options.fail !== undefined) {
          return Promise.resolve().then((): never => {
            throw options.fail;
          });
        }
        rows.push(values);
        return Promise.resolve(undefined);
      },
    }),
    // No `update`: a call to one would be a TypeError, and this module must never make one.
  } as unknown as FakeDatabase;
  return { db, rows, reads: () => reads };
}

function sqlError(code: string): Error {
  const error = new Error("insert into operator_accounts ... $1 $2");
  Object.defineProperty(error, "code", { value: code, enumerable: true });
  return error;
}

describe("a first Google sign-in", () => {
  it("creates a reviewer row with the marker in the hash column and no second factor", async () => {
    const { db, rows } = dbFor();
    const result = await provisionSelfServiceAccount(db, {
      provider: "google",
      sub: "p@demo.example",
    });
    expect(result).toEqual({ ok: true, roles: ["reviewer"], created: true });
    expect(rows).toEqual([
      {
        sub: "p@demo.example",
        email: "p@demo.example",
        passwordHash: GOOGLE_PASSWORD_MARKER,
        totpSecret: null,
        provider: "google",
        mfaRequired: false,
        roles: ["reviewer"],
        active: true,
      },
    ]);
    expect(GOOGLE_PASSWORD_MARKER).toBe("oauth:google");
  });

  it("reads an existing Google row back and inserts nothing", async () => {
    const existing: OperatorAccount = {
      ...OPERATOR,
      sub: "p@demo.example",
      email: "p@demo.example",
      passwordHash: GOOGLE_PASSWORD_MARKER,
      totpSecret: null,
      provider: "google",
      mfaRequired: false,
      roles: ["reviewer"],
    };
    const { db, rows } = dbFor({ existing });
    expect(
      await provisionSelfServiceAccount(db, { provider: "google", sub: existing.sub }),
    ).toEqual({
      ok: true,
      roles: ["reviewer"],
      created: false,
    });
    expect(rows).toEqual([]);
  });

  it("refuses an operator's address and leaves the row alone: no MFA bypass", async () => {
    const { db, rows } = dbFor({ existing: OPERATOR });
    expect(
      await provisionSelfServiceAccount(db, { provider: "google", sub: OPERATOR.sub }),
    ).toEqual({
      ok: false,
      code: "refused",
    });
    expect(rows).toEqual([]);
  });

  it("refuses an email account's address too: a password row keeps its own path", async () => {
    const light: OperatorAccount = {
      ...OPERATOR,
      totpSecret: null,
      mfaRequired: false,
      roles: ["reviewer"],
    };
    const { db, rows } = dbFor({ existing: light });
    expect(await provisionSelfServiceAccount(db, { provider: "google", sub: light.sub })).toEqual({
      ok: false,
      code: "refused",
    });
    expect(rows).toEqual([]);
  });

  it("refuses a deactivated Google account", async () => {
    const off: OperatorAccount = {
      ...OPERATOR,
      passwordHash: GOOGLE_PASSWORD_MARKER,
      totpSecret: null,
      provider: "google",
      mfaRequired: false,
      roles: ["reviewer"],
      active: false,
    };
    const { db, rows } = dbFor({ existing: off });
    expect(await provisionSelfServiceAccount(db, { provider: "google", sub: off.sub })).toEqual({
      ok: false,
      code: "refused",
    });
    expect(rows).toEqual([]);
  });
});

describe("an email sign-up", () => {
  it("creates a reviewer row with the given hash and no second factor", async () => {
    const { db, rows } = dbFor();
    const result = await provisionSelfServiceAccount(db, {
      provider: "password",
      sub: "p@demo.example",
      passwordHash: SCRYPT,
    });
    expect(result).toEqual({ ok: true, roles: ["reviewer"], created: true });
    expect(rows[0]).toEqual({
      sub: "p@demo.example",
      email: "p@demo.example",
      passwordHash: SCRYPT,
      totpSecret: null,
      provider: "password",
      mfaRequired: false,
      roles: ["reviewer"],
      active: true,
    });
  });

  it("refuses a taken address whatever created it, and never overwrites a credential", async () => {
    for (const existing of [
      OPERATOR,
      { ...OPERATOR, totpSecret: null, mfaRequired: false, roles: ["reviewer"] },
      {
        ...OPERATOR,
        passwordHash: GOOGLE_PASSWORD_MARKER,
        totpSecret: null,
        provider: "google" as const,
        mfaRequired: false,
      },
      { ...OPERATOR, active: false },
    ]) {
      const { db, rows } = dbFor({ existing });
      expect(
        await provisionSelfServiceAccount(db, {
          provider: "password",
          sub: existing.sub,
          passwordHash: SCRYPT,
        }),
        existing.provider,
      ).toEqual({ ok: false, code: "refused" });
      expect(rows).toEqual([]);
    }
  });
});

describe("the allowlist", () => {
  it("bounds who may self-provision, for both paths", async () => {
    for (const input of [
      { provider: "google", sub: "p@other.example" },
      { provider: "password", sub: "p@other.example", passwordHash: SCRYPT },
    ] as const) {
      const { db, rows } = dbFor();
      expect(
        await provisionSelfServiceAccount(db, input, ["bank.example"]),
        input.provider,
      ).toEqual({
        ok: false,
        code: "refused",
      });
      expect(rows).toEqual([]);
      const allowed = dbFor();
      expect(
        (await provisionSelfServiceAccount(allowed.db, input, ["bank.example", "other.example"]))
          .ok,
      ).toBe(true);
      expect(allowed.rows).toHaveLength(1);
    }
  });

  it("does not apply to an account that already exists", async () => {
    const existing: OperatorAccount = {
      ...OPERATOR,
      sub: "p@other.example",
      email: "p@other.example",
      passwordHash: GOOGLE_PASSWORD_MARKER,
      totpSecret: null,
      provider: "google",
      mfaRequired: false,
      roles: ["reviewer"],
    };
    const { db } = dbFor({ existing });
    expect(
      (
        await provisionSelfServiceAccount(db, { provider: "google", sub: existing.sub }, [
          "bank.example",
        ])
      ).ok,
    ).toBe(true);
  });

  it("matches the whole domain exactly", () => {
    expect(domainAllowed("p@bank.example", undefined)).toBe(true);
    expect(domainAllowed("p@bank.example", ["bank.example"])).toBe(true);
    expect(domainAllowed("p@sub.bank.example", ["bank.example"])).toBe(false);
    expect(domainAllowed("p@bank.example.evil", ["bank.example"])).toBe(false);
    expect(domainAllowed("p@evilbank.example", ["bank.example"])).toBe(false);
    expect(domainAllowed("p@bank.example", [])).toBe(false);
  });
});

describe("failures", () => {
  it("is unavailable when the register cannot be read, and inserts nothing", async () => {
    const { db, rows } = dbFor({ selectFails: true });
    expect(
      await provisionSelfServiceAccount(db, { provider: "google", sub: "p@demo.example" }),
    ).toEqual({
      ok: false,
      code: "unavailable",
    });
    expect(rows).toEqual([]);
  });

  it("reads a lost race as a taken address and anything else as unavailable", async () => {
    for (const [code, expected] of [
      ["23505", "refused"],
      ["23514", "unavailable"],
      ["57014", "unavailable"],
      ["08006", "unavailable"],
    ] as const) {
      const { db } = dbFor({ fail: sqlError(code) });
      expect(
        await provisionSelfServiceAccount(db, { provider: "google", sub: "p@demo.example" }),
        code,
      ).toEqual({ ok: false, code: expected });
    }
  });

  it("carries neither the address, the hash nor the SQL in a result", async () => {
    const results = [
      await provisionSelfServiceAccount(
        dbFor({ fail: new Error("insert into operator_accounts ($1)") }).db,
        {
          provider: "password",
          sub: "p@demo.example",
          passwordHash: SCRYPT,
        },
      ),
      await provisionSelfServiceAccount(dbFor({ existing: OPERATOR }).db, {
        provider: "google",
        sub: OPERATOR.sub,
      }),
      await provisionSelfServiceAccount(dbFor().db, { provider: "google", sub: "p@demo.example" }),
    ];
    const serialised = JSON.stringify(results);
    for (const literal of [
      "demo.example",
      "bank.example",
      "scrypt",
      "operator_accounts",
      "insert",
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });

  it("writes one value-free line to stderr for an unavailable register", async () => {
    const lines: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk: string | Uint8Array): boolean => {
      lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    };
    try {
      await provisionSelfServiceAccount(dbFor({ selectFails: true }).db, {
        provider: "google",
        sub: "p@demo.example",
      });
      await provisionSelfServiceAccount(dbFor({ fail: sqlError("57014") }).db, {
        provider: "password",
        sub: "p@demo.example",
        passwordHash: SCRYPT,
      });
      // A lost race is a taken address, not an outage: nothing is written for it.
      await provisionSelfServiceAccount(dbFor({ fail: sqlError("23505") }).db, {
        provider: "google",
        sub: "p@demo.example",
      });
    } finally {
      process.stderr.write = original;
    }
    expect(lines.map((line) => JSON.parse(line) as unknown)).toEqual([
      { self_service_unavailable: true, step: "read", sqlstate: null },
      { self_service_unavailable: true, step: "insert", sqlstate: "57014" },
    ]);
    for (const literal of ["demo.example", "scrypt", "operator_accounts", "select failed"]) {
      expect(lines.join(""), literal).not.toContain(literal);
    }
  });
});

describe("the module itself", () => {
  const SOURCE = readFileSync(fileURLToPath(new URL("./self-service.ts", import.meta.url)), "utf8");

  it("grants reviewer and names no other role", () => {
    expect([...SELF_SERVICE_ROLES]).toEqual(["reviewer"]);
    expect(SOURCE).not.toMatch(/["'`](admin|operator)["'`]/u);
  });

  it("never issues an UPDATE", () => {
    expect(SOURCE).not.toMatch(/\.update\(/u);
    expect(SOURCE).not.toMatch(/\bset\(/u);
  });
});
