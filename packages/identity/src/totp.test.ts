import { describe, expect, it } from "vitest";

import { decodeBase32, TOTP_DEFAULTS, totpEnrollmentUri, verifyTotp } from "./totp";

/**
 * The RFC 6238 vectors are the point of this suite: the secret is the ASCII string
 * `12345678901234567890`, which is `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` in base32, and the published
 * SHA-1 codes are eight digits. A six-digit implementation takes the low six, so 94287082 becomes
 * 287082. The expected values here were derived from the RFC's own definition independently of the
 * implementation under test.
 */

const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/** RFC 6238 §5 appendix B: unix seconds -> the published 8-digit SHA-1 code. */
const RFC_VECTORS: readonly (readonly [number, string, string])[] = [
  [59, "94287082", "287082"],
  [1_111_111_109, "07081804", "081804"],
  [2_000_000_000, "69279037", "279037"],
];

describe("verifyTotp: RFC 6238", () => {
  it.each(RFC_VECTORS)("accepts the published code at t=%i", (seconds, eight, six) => {
    const now = seconds * 1000;
    expect(verifyTotp(RFC_SECRET, six, now, { window: 0 })).toEqual({ valid: true });
    expect(verifyTotp(RFC_SECRET, eight, now, { window: 0, digits: 8 })).toEqual({ valid: true });
    // The neighbouring code is a different code.
    expect(verifyTotp(RFC_SECRET, six, now + 30_000, { window: 0 })).toEqual({ valid: false });
  });

  it("accepts one step on each side by default and nothing beyond", () => {
    const now = 59_000;
    const code = "287082";
    for (const drift of [-30_000, 0, 30_000]) {
      expect(verifyTotp(RFC_SECRET, code, now + drift), String(drift)).toEqual({ valid: true });
    }
    for (const drift of [-60_000, 60_000, 300_000]) {
      expect(verifyTotp(RFC_SECRET, code, now + drift), String(drift)).toEqual({ valid: false });
    }
    // `window: 0` narrows it to the current step alone.
    expect(verifyTotp(RFC_SECRET, code, now + 30_000, { window: 0 })).toEqual({ valid: false });
  });

  it("is a pure function: ten runs on the same input answer identically", () => {
    const answers = Array.from({ length: 10 }, () => verifyTotp(RFC_SECRET, "287082", 59_000));
    expect(answers).toEqual(Array.from({ length: 10 }, () => ({ valid: true })));
    expect(Object.isFrozen(verifyTotp(RFC_SECRET, "000000", 59_000))).toBe(true);
  });
});

describe("verifyTotp: refuses everything it cannot use", () => {
  it.each([
    ["five digits", "28708"],
    ["seven digits", "2870821"],
    ["letters", "28708a"],
    ["spaces", "287 82"],
    ["empty", ""],
    ["unicode digits", "٢٨٧٠٨٢"],
    ["leading plus", "+28708"],
  ])("refuses a code that is %s", (_label, code) => {
    expect(verifyTotp(RFC_SECRET, code, 59_000)).toEqual({ valid: false });
  });

  it.each([
    ["not base32", "0123456789abcdef0123456789abcdef"],
    ["lowercase", "gezdgnbvgy3tqojqgezdgnbvgy3tqojq"],
    ["too short", "GEZDGNBVGY3TQOJ"],
    ["padding in the middle", "GEZDGNBV=Y3TQOJQGEZDGNBVGY3TQOJQ"],
    ["empty", ""],
  ])("refuses a secret that is %s", (_label, secret) => {
    expect(verifyTotp(secret, "287082", 59_000)).toEqual({ valid: false });
  });

  it("refuses a clock that is not whole milliseconds, and malformed options", () => {
    for (const now of [59_000.5, Number.NaN, Number.POSITIVE_INFINITY, -1, "59000", null]) {
      expect(verifyTotp(RFC_SECRET, "287082", now), String(now)).toEqual({ valid: false });
    }
    for (const options of [
      { step: 0 },
      { step: 1_000 },
      { digits: 4 },
      { digits: 9 },
      { window: -1 },
      { window: 9 },
      { step: 30.5 },
    ]) {
      expect(verifyTotp(RFC_SECRET, "287082", 59_000, options), JSON.stringify(options)).toEqual({
        valid: false,
      });
    }
  });

  it("never throws, whatever it is handed", () => {
    const hostile = new Proxy(
      {},
      {
        get: () => {
          throw new Error("trap");
        },
      },
    ) as { step?: number };
    expect(() => verifyTotp(RFC_SECRET, "287082", 59_000, hostile)).not.toThrow();
    expect(verifyTotp(undefined, undefined, undefined)).toEqual({ valid: false });
    expect(verifyTotp(Symbol("s"), 287_082, 59_000)).toEqual({ valid: false });
  });
});

describe("decodeBase32 and enrolment", () => {
  it("decodes the RFC secret to its twenty ASCII bytes", () => {
    expect(Buffer.from(decodeBase32(RFC_SECRET) ?? []).toString("ascii")).toBe(
      "12345678901234567890",
    );
    // Padding is accepted only when it completes a block of eight.
    expect(decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====")).toBeUndefined();
    expect(decodeBase32("MFRGGZDFMZTWQ2LK")).not.toBeUndefined();
  });

  it("builds an otpauth URI the authenticator app can read", () => {
    const uri = totpEnrollmentUri({
      issuer: "evorra",
      account: "operator@bank.example",
      secretBase32: RFC_SECRET,
    });
    expect(uri.startsWith("otpauth://totp/evorra:operator%40bank.example?")).toBe(true);
    expect(uri).toContain(`secret=${RFC_SECRET}`);
    expect(uri).toContain(`digits=${String(TOTP_DEFAULTS.digits)}`);
    expect(uri).toContain(`period=${String(TOTP_DEFAULTS.step)}`);
  });
});
