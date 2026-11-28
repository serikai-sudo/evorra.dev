import { readFileSync } from "node:fs";

import { randomBytes } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  createOperatorSecretsPort,
  generateTotpSecret,
  hashPassword,
  SCRYPT_DEFAULTS,
  SECRET_LIMITS,
  TOTP_WRAP_DOMAIN,
  unwrapTotpSecret,
  verifyPassword,
  wrapTotpSecret,
} from "./operator-secrets";
import { verifyTotp } from "./totp";

/**
 * The scrypt cost is lowered in these tests on purpose: the production parameters take about a
 * tenth of a second per hash by design, which is the point of them, and the behaviour under test
 * is the record format and the comparison, not the cost.
 */
const FAST = { cost: 1_024, blockSize: 8, parallelization: 1 } as const;
const PASSWORD = "correct horse battery staple";
const KEY = randomBytes(32);

describe("password hashing", () => {
  it("round-trips, and refuses the wrong password", () => {
    const hashed = hashPassword(PASSWORD, FAST);
    expect(hashed.ok).toBe(true);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    expect(verifyPassword(PASSWORD, hashed.encoded)).toBe(true);
    expect(verifyPassword(`${PASSWORD} `, hashed.encoded)).toBe(false);
    expect(verifyPassword(PASSWORD.toUpperCase(), hashed.encoded)).toBe(false);
    // The record describes its own parameters, so the cost can be raised without a migration.
    expect(hashed.encoded.split("$").slice(0, 4)).toEqual(["scrypt", "1024", "8", "1"]);
    expect(hashed.encoded.split("$")).toHaveLength(6);
  });

  it("salts every hash, so the same password stores differently each time", () => {
    const first = hashPassword(PASSWORD, FAST);
    const second = hashPassword(PASSWORD, FAST);
    if (!first.ok || !second.ok) {
      throw new Error("hashing failed");
    }
    expect(first.encoded).not.toBe(second.encoded);
    expect(verifyPassword(PASSWORD, first.encoded)).toBe(true);
    expect(verifyPassword(PASSWORD, second.encoded)).toBe(true);
  });

  it("verifies against the production parameters as well", () => {
    const hashed = hashPassword(PASSWORD);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    expect(hashed.encoded.split("$")[1]).toBe(String(SCRYPT_DEFAULTS.cost));
    expect(verifyPassword(PASSWORD, hashed.encoded)).toBe(true);
  });

  it.each([
    ["too short", "short"],
    ["empty", ""],
    ["not a string", 12_345],
    ["null", null],
  ])("refuses a password that is %s", (_label, password) => {
    expect(hashPassword(password, FAST)).toEqual({ ok: false, code: "invalid_password" });
    expect(verifyPassword(password, "scrypt$1024$8$1$AAAA$AAAA")).toBe(false);
  });

  it("refuses parameters it will not run", () => {
    const rejected = [
      { cost: 3 },
      { cost: 512 },
      { cost: 2_097_152 },
      { blockSize: 0 },
      { parallelization: 0 },
    ];
    for (const params of rejected) {
      expect(hashPassword(PASSWORD, params), JSON.stringify(params)).toEqual({
        ok: false,
        code: "invalid_params",
      });
    }
  });

  it.each([
    ["wrong scheme", "bcrypt$1024$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAA"],
    ["too few fields", "scrypt$1024$8$1$AAAA"],
    ["short salt", "scrypt$1024$8$1$AAAA$AAAA"],
    ["not a string", 42],
    ["empty", ""],
  ])("treats a malformed record as a failed verification, not an error (%s)", (_label, encoded) => {
    expect(verifyPassword(PASSWORD, encoded)).toBe(false);
  });
});

/** The account a wrapped seed belongs to; it is the GCM additional data. */
const ACCOUNT = "aigerim@bank.example";

describe("TOTP secret wrapping", () => {
  it("round-trips a generated secret, which still verifies codes", () => {
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    const wrapped = wrapTotpSecret(secret, KEY, ACCOUNT);
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    // The ciphertext carries nothing of the plaintext.
    expect(Buffer.from(wrapped.wrapped).toString("utf8")).not.toContain(secret.slice(0, 8));
    const unwrapped = unwrapTotpSecret(wrapped.wrapped, KEY, ACCOUNT);
    expect(unwrapped).toEqual({ ok: true, secretBase32: secret });
    if (!unwrapped.ok) {
      throw new Error(unwrapped.code);
    }
    // The recovered secret is the live one: a wrong code against it is still a decided answer.
    expect(verifyTotp(unwrapped.secretBase32, "000000", 59_000).valid).toBe(false);
  });

  it("uses a fresh salt, so one secret has many ciphertexts", () => {
    const secret = generateTotpSecret();
    const first = wrapTotpSecret(secret, KEY, ACCOUNT);
    const second = wrapTotpSecret(secret, KEY, ACCOUNT);
    if (!first.ok || !second.ok) {
      throw new Error("wrapping failed");
    }
    expect(Buffer.from(first.wrapped).equals(Buffer.from(second.wrapped))).toBe(false);
    expect(unwrapTotpSecret(first.wrapped, KEY, ACCOUNT)).toEqual({
      ok: true,
      secretBase32: secret,
    });
    expect(unwrapTotpSecret(second.wrapped, KEY, ACCOUNT)).toEqual({
      ok: true,
      secretBase32: secret,
    });
  });

  it("fails closed on a tampered record or the wrong key, without saying which", () => {
    const secret = generateTotpSecret();
    const wrapped = wrapTotpSecret(secret, KEY, ACCOUNT);
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    expect(unwrapTotpSecret(wrapped.wrapped, randomBytes(32), ACCOUNT)).toEqual({
      ok: false,
      code: "crypto_failed",
    });
    // One flipped bit anywhere: salt, iv, tag or ciphertext.
    const positions = [
      0,
      SECRET_LIMITS.wrapSaltLength,
      SECRET_LIMITS.wrapSaltLength + SECRET_LIMITS.wrapIvLength,
      wrapped.wrapped.length - 1,
    ];
    for (const index of positions) {
      const tampered = Uint8Array.from(wrapped.wrapped);
      tampered[index] = (tampered[index] ?? 0) ^ 0x01;
      expect(unwrapTotpSecret(tampered, KEY, ACCOUNT).ok, String(index)).toBe(false);
    }
  });

  it("refuses a key that is too short and input that is not bytes", () => {
    const secret = generateTotpSecret();
    for (const key of [randomBytes(31), "a".repeat(64), null, undefined, 32]) {
      expect(wrapTotpSecret(secret, key, ACCOUNT).ok, String(key)).toBe(false);
      expect(unwrapTotpSecret(new Uint8Array(64), key, ACCOUNT).ok, String(key)).toBe(false);
    }
    expect(wrapTotpSecret("", KEY, ACCOUNT)).toEqual({ ok: false, code: "invalid_secret" });
    expect(unwrapTotpSecret(new Uint8Array(8), KEY, ACCOUNT)).toEqual({
      ok: false,
      code: "invalid_secret",
    });
    expect(unwrapTotpSecret("not bytes", KEY, ACCOUNT)).toEqual({
      ok: false,
      code: "invalid_secret",
    });
  });

  it("binds the wrapping key to its own purpose", () => {
    // The HKDF info is a constant of this module: a key derived for another purpose, even from
    // the same material, does not open these records.
    expect(TOTP_WRAP_DOMAIN).toBe("mcpshield-operator/totp-wrap-v1");
  });

  it("never lets a secret, a password or a key reach a result or a code", () => {
    const secret = generateTotpSecret();
    const hashed = hashPassword(PASSWORD, FAST);
    const wrapped = wrapTotpSecret(secret, KEY, ACCOUNT);
    const failures = [
      hashPassword("short", FAST),
      hashPassword(PASSWORD, { cost: 3 }),
      wrapTotpSecret(secret, randomBytes(8), ACCOUNT),
      unwrapTotpSecret(new Uint8Array(64), KEY, ACCOUNT),
    ];
    const serialized = JSON.stringify(failures);
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain(PASSWORD);
    expect(serialized).not.toContain(KEY.toString("base64"));
    // The hash record carries the salt and digest by necessity, never the password itself.
    if (hashed.ok) {
      expect(hashed.encoded).not.toContain(PASSWORD);
    }
    if (wrapped.ok) {
      expect(Buffer.from(wrapped.wrapped).toString("base64")).not.toContain(secret);
    }
  });
});

/**
 * What the security review of step 20a found, kept as regressions: a wrapped seed that belonged
 * to no account, a stored record that could demand fifteen times the nominal work, a key of one
 * repeated byte, and a result object that carried the wrapping key in serialisable form.
 */
describe("findings of the step 20a review", () => {
  it("binds a wrapped seed to its account, so a blob cannot be moved to a stronger one", () => {
    const secret = generateTotpSecret();
    const wrapped = wrapTotpSecret(secret, KEY, "ordinary@bank.example");
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    // The exploit the additional data closes: whoever can INSERT a row creates an `admin`
    // account and gives it the seed from their own ordinary account.
    expect(unwrapTotpSecret(wrapped.wrapped, KEY, "admin@bank.example")).toEqual({
      ok: false,
      code: "crypto_failed",
    });
    expect(unwrapTotpSecret(wrapped.wrapped, KEY, "ordinary@bank.example")).toEqual({
      ok: true,
      secretBase32: secret,
    });
  });

  it.each([
    ["an uppercase variant", "Ordinary@bank.example"],
    ["a decomposed spelling", "cafe\u0301@bank.example"],
    ["no domain dot", "ordinary@bank"],
    ["empty", ""],
    ["not a string", 42],
    ["two at signs", "a@b@bank.example"],
  ])("refuses %s as the account a seed belongs to", (_label, account) => {
    expect(wrapTotpSecret(generateTotpSecret(), KEY, account)).toEqual({
      ok: false,
      code: "invalid_params",
    });
    expect(unwrapTotpSecret(new Uint8Array(64), KEY, account)).toEqual({
      ok: false,
      code: "invalid_params",
    });
  });

  it("refuses a key of one repeated byte, which is a placeholder and not a key", () => {
    const secret = generateTotpSecret();
    for (const key of [new Uint8Array(32), new Uint8Array(40).fill(0xff)]) {
      expect(wrapTotpSecret(secret, key, "a@bank.example")).toEqual({
        ok: false,
        code: "invalid_key",
      });
    }
    // One differing byte is enough to be a key as far as this check is concerned.
    const almost = new Uint8Array(32);
    almost[31] = 1;
    expect(wrapTotpSecret(secret, almost, "a@bank.example").ok).toBe(true);
  });

  it.each([
    ["a record demanding p=16", "scrypt$1024$8$16$"],
    ["a record demanding r=64", "scrypt$1024$64$1$"],
    ["a record demanding r=17", "scrypt$1024$17$1$"],
    ["a record demanding p=3", "scrypt$1024$8$3$"],
    // Accepted by the bounds and refused by scrypt itself (N < 2^(16r)): the KDF's own catch
    // takes it through the equal-work path rather than answering fast.
    ["a record scrypt itself refuses", "scrypt$131072$1$1$"],
  ])("refuses %s, because the record bounds the work one attempt costs", (_label, prefix) => {
    const hashed = hashPassword(PASSWORD, FAST);
    if (!hashed.ok) {
      throw new Error(hashed.code);
    }
    const tail = hashed.encoded.split("$").slice(4).join("$");
    expect(verifyPassword(PASSWORD, `${prefix}${tail}`)).toBe(false);
    // And the parameters are refused at the hashing end too, not only when reading a record.
    const [, cost, blockSize, parallelization] = prefix.split("$");
    const params = {
      cost: Number(cost),
      blockSize: Number(blockSize),
      parallelization: Number(parallelization),
    };
    // The bounds refuse them as parameters; the one scrypt itself refuses fails in the KDF, and
    // either way nothing is hashed at an unbounded cost.
    const demanded = hashPassword(PASSWORD, params);
    expect(demanded.ok).toBe(false);
    if (!demanded.ok) {
      expect(["invalid_params", "crypto_failed"]).toContain(demanded.code);
    }
  });

  it("answers a malformed record with the same work a wrong password costs", () => {
    // A timing assertion would not be deterministic, and this repository does not have
    // non-deterministic tests, so the structure is pinned instead: inside `verifyPassword`,
    // every path that gives up on the stored record goes through the equal-work helper. A
    // record that answered instantly would tell a caller that this account has no hash to check.
    const source = readFileSync(new URL("./operator-secrets.ts", import.meta.url), "utf8");
    const body = source.slice(
      source.indexOf("export function verifyPassword"),
      source.indexOf("function wrapKey"),
    );
    expect(body).not.toBe("");
    // Two bare `return false`s remain, and neither is about the stored record: one refuses a
    // password the caller supplied themselves, and one is the outer catch, which is unreachable
    // for a record because the parameters are bounded so scrypt cannot refuse them.
    expect(body.split("return false;").length - 1).toBe(2);
    expect(body.split("return equalWorkFalse(password);").length - 1).toBe(5);
  });

  it("hands out the wrapping key as a port, so no result object can disclose it", () => {
    const port = createOperatorSecretsPort(KEY);
    const secret = generateTotpSecret();
    const wrapped = port.wrap(secret, "a@bank.example");
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    expect(port.unwrap(wrapped.wrapped, "a@bank.example")).toEqual({
      ok: true,
      secretBase32: secret,
    });
    // The exploit the port closes: the key bytes recovered from a serialised configuration.
    const serialized = JSON.stringify({ secrets: port });
    expect(serialized).toBe('{"secrets":{}}');
    expect(serialized).not.toContain(String(KEY[0]));
    expect(Object.isFrozen(port)).toBe(true);
    // A copy is held, so clearing the caller's buffer afterwards does not disarm the port.
    const material = Uint8Array.from(KEY);
    const copied = createOperatorSecretsPort(material);
    material.fill(0);
    expect(copied.unwrap(wrapped.wrapped, "a@bank.example").ok).toBe(true);
  });
});
