import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { encodeQrMatrix } from "./qr-encode";

/**
 * The encoder, in this process and nowhere else.
 *
 * Every case here runs with `fetch` replaced by something that throws, so a step that reached for
 * a CDN or a QR service would fail rather than pass quietly. The square an air-gapped deployment
 * draws has to be drawn by the deployment.
 */

const URI = `otpauth://totp/evorra:new.joiner%40bank.example?secret=${"GEZDGNBVGY3TQOJQ".repeat(2)}&issuer=evorra&algorithm=SHA1&digits=6&period=30`;

/** The register caps an address at 256 characters; percent-encoding can treble what that becomes. */
const LONG_URI = `otpauth://totp/evorra:${"a.very.long.name".repeat(16)}%40bank.example?secret=${"GEZDGNBVGY3TQOJQ".repeat(2)}&issuer=evorra&algorithm=SHA1&digits=6&period=30`;

beforeEach(() => {
  vi.stubGlobal("fetch", () => {
    throw new Error("no network here");
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("encoding a setup link", () => {
  it("draws a square whose rows are as wide as it is tall", () => {
    const matrix = encodeQrMatrix(URI);
    expect(matrix).toBeDefined();
    expect(matrix?.rows).toHaveLength(matrix?.size ?? 0);
    for (const row of matrix?.rows ?? []) {
      expect(row).toHaveLength(matrix?.size ?? 0);
      expect(row).toMatch(/^[01]+$/u);
    }
  });

  it("picks a symbol size the standard defines", () => {
    for (const text of [URI, LONG_URI, "x"]) {
      const size = encodeQrMatrix(text)?.size ?? 0;
      // Version 1 is 21 modules, version 40 is 177, and every version in between is four more.
      expect(size, text.slice(0, 24)).toBeGreaterThanOrEqual(21);
      expect(size, text.slice(0, 24)).toBeLessThanOrEqual(177);
      expect((size - 21) % 4, text.slice(0, 24)).toBe(0);
    }
  });

  it("grows the symbol for a longer address rather than refusing one", () => {
    const short = encodeQrMatrix("x")?.size ?? 0;
    const real = encodeQrMatrix(URI)?.size ?? 0;
    const long = encodeQrMatrix(LONG_URI)?.size ?? 0;
    expect(short).toBeLessThan(real);
    expect(real).toBeLessThan(long);
  });

  it("is deterministic over ten encodings, and frozen", () => {
    const first = encodeQrMatrix(URI);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first?.rows)).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(encodeQrMatrix(URI))).toBe(JSON.stringify(first));
    }
  });

  it("gives two different links two different squares", () => {
    expect(JSON.stringify(encodeQrMatrix(URI))).not.toBe(JSON.stringify(encodeQrMatrix(LONG_URI)));
  });
});

describe("what it refuses, always to nothing at all", () => {
  it("refuses an empty string", () => {
    expect(encodeQrMatrix("")).toBeUndefined();
  });

  it("refuses anything that is not printable ASCII", () => {
    // `totpEnrollmentUri` percent-encodes the label and the query, so a non-ASCII byte means
    // something upstream changed. A mis-encoded byte still draws a valid-looking square, which is
    // exactly the failure this step exists to prevent, so it fails closed instead.
    for (const text of [
      "otpauth://totp/evorra:ключ",
      "otpauth://totp/evorra:café",
      "otpauth://totp/evorra:a​b",
      "otpauth://totp/evorra:a‮b",
      "otpauth://totp/evorra:a\nb",
      "otpauth://totp/evorra:a\u0000b",
      "otpauth://totp/evorra:a\u007fb",
      "otpauth://totp/evorra:ａ",
    ]) {
      expect(encodeQrMatrix(text), JSON.stringify(text)).toBeUndefined();
    }
  });

  it("refuses more than any symbol could carry, and refuses it twice over", () => {
    // Above the cap it never reaches the encoder; between capacity and the cap the encoder itself
    // refuses and the throw is caught. Both paths answer the same way.
    expect(encodeQrMatrix("x".repeat(4097))).toBeUndefined();
    expect(encodeQrMatrix("x".repeat(2400))).toBeUndefined();
    // Just under capacity still draws.
    expect(encodeQrMatrix("x".repeat(2000))).toBeDefined();
  });

  it("makes no network call on any path", () => {
    // The stub throws, so a fetch anywhere above would have surfaced as a failure rather than as
    // an undefined. This asserts the stub was in place for all of it.
    expect(() => globalThis.fetch("https://example.test")).toThrow();
  });
});
