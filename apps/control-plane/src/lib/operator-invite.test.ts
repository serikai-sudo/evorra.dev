import {
  decodeBase32,
  unwrapTotpSecret,
  verifyPassword,
  verifyTotp,
  wrapTotpSecret,
} from "@mcpshield/identity";
import { createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";

import { inviteOperator, INVITABLE_ROLES, type InviteDeps } from "./operator-invite";

/**
 * Creating an operator account.
 *
 * The write itself is proved on a real register in `governance.integration.test.ts`, together with
 * the only thing that really matters about an enrolment: that the new operator can sign in with
 * what this returned. What is pinned here is the writer's reasoning — the one spelling of an
 * address, the roles it refuses, and the two secrets it produces exactly once.
 */

/** A real key, so a sealed seed in a test is a sealed seed. */
const KEY = randomBytes(32);

/**
 * The code an authenticator would show, derived from RFC 6238 rather than from the implementation
 * under test: HMAC-SHA1 over the counter, the dynamic truncation of RFC 4226 §5.4, modulo 10^6.
 */
function totpCodeFor(secretBase32: string, nowMs: number): string {
  const secret = decodeBase32(secretBase32);
  if (secret === undefined) {
    throw new Error("not base32");
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1_000 / 30)));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const truncated = mac.readUInt32BE(offset) & 0x7f_ff_ff_ff;
  return String(truncated % 1_000_000).padStart(6, "0");
}

type FakeDatabase = Parameters<typeof inviteOperator>[0];

type Inserted = Record<string, unknown>;

/**
 * Enough of drizzle for this writer: the read of the acting admin's own row, and the insert.
 * `actor` is what the register says about the admin pressing the button — the default is an active
 * one, because every other case is about something else.
 */
function dbFor(
  options: {
    readonly fail?: unknown;
    readonly actor?: { readonly active: boolean } | undefined;
    readonly actorFails?: boolean;
  } = {},
): { readonly db: FakeDatabase; readonly rows: Inserted[] } {
  const rows: Inserted[] = [];
  const actor = "actor" in options ? options.actor : { active: true };
  const db = {
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () =>
            options.actorFails === true
              ? Promise.resolve().then((): never => {
                  throw new Error("select failed");
                })
              : Promise.resolve(actor === undefined ? [] : [actor]),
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
  } as unknown as FakeDatabase;
  return { db, rows };
}

const ADMIN = "admin@bank.example";

/** The input a deployment builds, with the acting admin filled in. */
function request(
  email: string,
  roles: readonly string[] = ["reviewer"],
): Parameters<typeof inviteOperator>[1] {
  return { email, roles, actorSub: ADMIN };
}

function sqlError(code: string): Error {
  const error = new Error("insert into operator_accounts ... $1 $2 $3");
  Object.defineProperty(error, "code", { value: code, enumerable: true });
  return error;
}

/**
 * The deps a deployment passes. `createOperatorSecretsPort` is not in the identity barrel, so the
 * port is assembled here from the two free functions it closes over — the same code, the same key.
 */
function deps(): InviteDeps {
  return {
    secrets: {
      wrap: (secret, account) => wrapTotpSecret(secret, KEY, account),
      unwrap: (wrapped, account) => unwrapTotpSecret(wrapped, KEY, account),
    },
  };
}

describe("creating an operator", () => {
  it("stores a hash and a sealed seed, and returns both secrets once", async () => {
    const { db, rows } = dbFor();
    const created = await inviteOperator(db, request("New.Operator@Bank.Example"), deps());
    if (!created.ok) {
      throw new Error(created.code);
    }
    // One identity, one spelling: the address is lower cased before it is used for anything.
    expect(created.sub).toBe("new.operator@bank.example");
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row?.["sub"]).toBe("new.operator@bank.example");
    expect(row?.["email"]).toBe("new.operator@bank.example");
    expect(row?.["roles"]).toEqual(["reviewer"]);
    expect(row?.["active"]).toBe(true);

    // The password is stored only as a scrypt record, and the record is of the password returned.
    const stored = row?.["passwordHash"];
    expect(typeof stored).toBe("string");
    expect(stored).toMatch(/^scrypt\$/u);
    expect(stored).not.toContain(created.temporaryPassword);
    expect(verifyPassword(created.temporaryPassword, stored)).toBe(true);
    expect(verifyPassword(`${created.temporaryPassword}x`, stored)).toBe(false);

    // The seed is stored sealed to this address, and the seed returned is the one that unseals.
    const sealed = row?.["totpSecret"];
    expect(sealed).toBeInstanceOf(Uint8Array);
    expect(unwrapTotpSecret(sealed, KEY, created.sub)).toEqual({
      ok: true,
      secretBase32: created.secretBase32,
    });
    // And to no other address: a blob copied into another account does not open.
    expect(unwrapTotpSecret(sealed, KEY, "other@bank.example").ok).toBe(false);

    // The seed works as a second factor, which is the whole point of the enrolment.
    const code = totpCodeFor(created.secretBase32, Date.now());
    expect(verifyTotp(created.secretBase32, code, Date.now())).toEqual({ valid: true });
    expect(created.uri.startsWith("otpauth://totp/evorra:")).toBe(true);
    expect(created.uri).toContain(created.secretBase32);
  });

  it("refuses an address that cannot be one identity", async () => {
    const { db, rows } = dbFor();
    for (const email of [
      "",
      "   ",
      "no-at-sign",
      "two@@bank.example",
      "a@bank.example​",
      "a\u0007@bank.example",
      `${"x".repeat(250)}@bank.example`,
      7,
      null,
      undefined,
    ]) {
      expect(
        await inviteOperator(db, request(email as string), deps()),
        JSON.stringify(email),
      ).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(rows).toEqual([]);
  });

  it("creates readers only, and says which rule that is", async () => {
    // Two different reasons, one answer: `admin` because a creation leaves no entry in the chain,
    // `operator` because whoever creates an account holds its first password and this build has
    // no way for them to change it, so an approving account would be four eyes on one person.
    const { db, rows } = dbFor();
    for (const roles of [
      ["admin"],
      ["admin", "operator"],
      ["reviewer", "admin"],
      ["operator"],
      ["operator", "reviewer"],
    ]) {
      expect(
        await inviteOperator(db, request("a@bank.example", roles), deps()),
        JSON.stringify(roles),
      ).toEqual({ ok: false, code: "role_not_grantable" });
    }
    expect(rows).toEqual([]);
  });

  it("needs at least one role it recognises", async () => {
    const { db, rows } = dbFor();
    for (const roles of [[], ["root"], ["Reviewer"], ["reviewer", "root"], [""]]) {
      expect(
        await inviteOperator(db, request("a@bank.example", roles), deps()),
        JSON.stringify(roles),
      ).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(rows).toEqual([]);
  });

  it("grants exactly one role, and deduplicates a repeat of it", async () => {
    const { db, rows } = dbFor();
    const created = await inviteOperator(
      db,
      request("a@bank.example", ["reviewer", "reviewer"]),
      deps(),
    );
    expect(created.ok && created.roles).toEqual(["reviewer"]);
    expect(rows[0]?.["roles"]).toEqual(["reviewer"]);
    expect([...INVITABLE_ROLES]).toEqual(["reviewer"]);
  });

  it("creates nobody for an admin the register no longer lists as active", async () => {
    // A session carries its roles for fifteen minutes without consulting the register, so an
    // admin deactivated a minute ago still holds a token that says `admin`.
    for (const actor of [{ active: false }, undefined]) {
      const { db, rows } = dbFor({ actor });
      expect(
        await inviteOperator(db, request("new@bank.example"), deps()),
        JSON.stringify(actor),
      ).toEqual({ ok: false, code: "actor_inactive" });
      expect(rows).toEqual([]);
    }
  });

  it("creates nobody when the admin's own row cannot be read", async () => {
    const { db, rows } = dbFor({ actorFails: true });
    expect(await inviteOperator(db, request("new@bank.example"), deps())).toEqual({
      ok: false,
      code: "unavailable",
    });
    expect(rows).toEqual([]);
  });

  it("refuses an acting address that could not name a row", async () => {
    const { db, rows } = dbFor();
    for (const actorSub of ["", "no-at-sign", "two@@bank.example"]) {
      expect(
        await inviteOperator(
          db,
          { email: "new@bank.example", roles: ["reviewer"], actorSub },
          deps(),
        ),
        actorSub,
      ).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(rows).toEqual([]);
  });

  it("tells a duplicate address from a refusal and from a write with no answer", async () => {
    for (const [code, expected] of [
      ["23505", "taken"],
      ["23514", "rejected"],
      ["23503", "rejected"],
      // Neither a timeout nor a lost connection says whether the row landed, and the secrets for
      // it are gone either way, so an admin is told to look rather than told nothing happened.
      ["57014", "unconfirmed"],
      ["08006", "unconfirmed"],
    ] as const) {
      const { db } = dbFor({ fail: sqlError(code) });
      expect(await inviteOperator(db, request("a@bank.example"), deps()), code).toEqual({
        ok: false,
        code: expected,
      });
    }
  });

  it("creates nothing when the seed cannot be sealed", async () => {
    const { db, rows } = dbFor();
    const refusing: InviteDeps = {
      secrets: {
        wrap: () => ({ ok: false, code: "invalid_key" }),
        unwrap: () => ({ ok: false, code: "invalid_key" }),
      },
    };
    expect(await inviteOperator(db, request("a@bank.example"), refusing)).toEqual({
      ok: false,
      code: "secret_failed",
    });
    expect(rows).toEqual([]);
  });

  it("never carries a secret or the SQL in a refusal", async () => {
    const { db } = dbFor({
      fail: new Error(
        "Failed query: insert into operator_accounts values ($1, 'scrypt$16384$...')",
      ),
    });
    const result = await inviteOperator(db, request("a@bank.example"), deps());
    const serialised = JSON.stringify(result);
    for (const literal of ["scrypt", "operator_accounts", "insert"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });

  it("produces a different password and a different seed every time", async () => {
    const passwords = new Set<string>();
    const seeds = new Set<string>();
    for (let n = 0; n < 8; n += 1) {
      const { db } = dbFor();
      const created = await inviteOperator(db, request(`n${String(n)}@bank.example`), deps());
      if (!created.ok) {
        throw new Error(created.code);
      }
      passwords.add(created.temporaryPassword);
      seeds.add(created.secretBase32);
      expect(created.temporaryPassword).toMatch(/^[a-zA-Z0-9]{16}$/u);
    }
    expect(passwords.size).toBe(8);
    expect(seeds.size).toBe(8);
  });
});
