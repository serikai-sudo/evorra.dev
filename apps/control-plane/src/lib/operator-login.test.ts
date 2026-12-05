import { hashPassword } from "@mcpshield/identity";
import { describe, expect, it } from "vitest";

import type { OperatorAccount } from "./operator-accounts";
import { decidePassword, decideTotp } from "./operator-login";

/**
 * What the two login decisions say about the second factor, on a fake of the one read they make.
 * The decisions against a real register are in `operator-login.integration.test.ts`; this pins the
 * branch hosted mode added: a correct password reports whether a code must follow, and an account
 * with no seed is refused at the second step rather than waved through it.
 */

type Db = Parameters<typeof decidePassword>[0];
type Auth = Parameters<typeof decideTotp>[1];

const CHEAP = { cost: 1024, blockSize: 8, parallelization: 1 } as const;
const PASSWORD = "correct horse battery staple";

function dbWith(account: OperatorAccount | undefined): Db {
  return {
    select: () => ({
      from: () => ({
        where: () => ({
          limit: () => Promise.resolve(account === undefined ? [] : [account]),
        }),
      }),
    }),
  } as unknown as Db;
}

function hashed(): string {
  const record = hashPassword(PASSWORD, CHEAP);
  if (!record.ok) {
    throw new Error(record.code);
  }
  return record.encoded;
}

const HASH = hashed();

const OPERATOR: OperatorAccount = {
  sub: "officer@bank.example",
  email: "officer@bank.example",
  passwordHash: HASH,
  totpSecret: new Uint8Array(60),
  provider: "password",
  mfaRequired: true,
  roles: ["operator"],
  active: true,
};

const SELF_SERVICE: OperatorAccount = {
  ...OPERATOR,
  sub: "p@demo.example",
  email: "p@demo.example",
  totpSecret: null,
  mfaRequired: false,
  roles: ["reviewer"],
};

function authCounting(): { readonly auth: Auth; readonly unwraps: () => number } {
  let unwraps = 0;
  const auth = {
    secrets: {
      unwrap: () => {
        unwraps += 1;
        return { ok: false, code: "invalid_secret" };
      },
      wrap: () => ({ ok: false, code: "invalid_key" }),
    },
  } as unknown as Auth;
  return { auth, unwraps: () => unwraps };
}

describe("the password decision", () => {
  it("reports that an operator must still present a code", async () => {
    expect(await decidePassword(dbWith(OPERATOR), OPERATOR.sub, PASSWORD)).toEqual({
      accepted: true,
      roles: ["operator"],
      mfaRequired: true,
    });
  });

  it("reports that a self-service account has no code to present", async () => {
    expect(await decidePassword(dbWith(SELF_SERVICE), SELF_SERVICE.sub, PASSWORD)).toEqual({
      accepted: true,
      roles: ["reviewer"],
      mfaRequired: false,
    });
  });

  it("refuses a Google row's marker as a password, like any wrong password", async () => {
    const google: OperatorAccount = {
      ...SELF_SERVICE,
      passwordHash: "oauth:google",
      provider: "google",
    };
    for (const password of ["oauth:google", PASSWORD, ""]) {
      expect(await decidePassword(dbWith(google), google.sub, password), password).toEqual({
        accepted: false,
      });
    }
  });

  it("refuses a wrong password, a missing row and a deactivated account identically", async () => {
    for (const [account, password] of [
      [OPERATOR, "wrong"],
      [undefined, PASSWORD],
      [{ ...OPERATOR, active: false }, PASSWORD],
    ] as const) {
      expect(await decidePassword(dbWith(account), OPERATOR.sub, password)).toEqual({
        accepted: false,
      });
    }
  });
});

describe("the second factor", () => {
  it("refuses an account with no seed before touching the wrapping key", async () => {
    const { auth, unwraps } = authCounting();
    expect(
      await decideTotp(dbWith(SELF_SERVICE), auth, SELF_SERVICE.sub, "123456", Date.now()),
    ).toEqual({
      accepted: false,
    });
    expect(unwraps()).toBe(0);
  });

  it("reaches the wrapping key for an account that holds a seed", async () => {
    const { auth, unwraps } = authCounting();
    expect(await decideTotp(dbWith(OPERATOR), auth, OPERATOR.sub, "123456", Date.now())).toEqual({
      accepted: false,
    });
    expect(unwraps()).toBe(1);
  });

  it("refuses a missing or deactivated account without touching the wrapping key", async () => {
    for (const account of [undefined, { ...OPERATOR, active: false }]) {
      const { auth, unwraps } = authCounting();
      expect(await decideTotp(dbWith(account), auth, OPERATOR.sub, "123456", Date.now())).toEqual({
        accepted: false,
      });
      expect(unwraps()).toBe(0);
    }
  });
});
