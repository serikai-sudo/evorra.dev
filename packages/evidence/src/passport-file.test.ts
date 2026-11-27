import { describe, expect, it } from "vitest";

import { exportPassport, MAX_PASSPORT_BYTES, parsePassport, SECTION_ORDER } from "./passport-file";
import { sealPassport } from "./seal";
import { FIXED_CLOCK, northStarInput, TEST_SIGNER, TEST_VERIFIER } from "./test-support";
import type { Passport } from "./types";
import { verifyPassport } from "./verify";

function sealed(): Passport {
  const result = sealPassport(northStarInput(), { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.passport;
}

describe("passport file", () => {
  it("exports readable JSON in the documented section order and parses back to a valid passport", () => {
    const passport = sealed();
    const text = exportPassport(passport);
    expect(text.endsWith("\n")).toBe(true);
    expect(Object.keys(JSON.parse(text) as Record<string, unknown>)).toEqual([...SECTION_ORDER]);
    const parsed = parsePassport(text);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(verifyPassport(parsed.value, { verifier: TEST_VERIFIER })).toEqual({
        valid: true,
        failures: [],
      });
    }
  });

  it("is a function of the content alone: the same bytes before and after a round trip", () => {
    const passport = sealed();
    const text = exportPassport(passport);
    const parsed = parsePassport(text);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(exportPassport(parsed.value as Passport)).toBe(text);
    // Nested keys are in canonical order, so a reordered object exports identically.
    const reordered = {
      ...passport,
      layers: {
        dataFlow: passport.layers.dataFlow,
        network: passport.layers.network,
        database: passport.layers.database,
        cedar: passport.layers.cedar,
      },
    };
    expect(exportPassport(reordered)).toBe(text);
  });

  it("refuses text that is not JSON, not an object or too large, without throwing", () => {
    expect(parsePassport("{not json")).toEqual({ ok: false, code: "invalid_json" });
    expect(parsePassport("")).toEqual({ ok: false, code: "invalid_json" });
    expect(parsePassport("[]")).toEqual({ ok: false, code: "not_an_object" });
    expect(parsePassport("null")).toEqual({ ok: false, code: "not_an_object" });
    expect(parsePassport('"passport"')).toEqual({ ok: false, code: "not_an_object" });
    expect(parsePassport(" ".repeat(MAX_PASSPORT_BYTES + 1))).toEqual({
      ok: false,
      code: "too_large",
    });
    // The limit is in UTF-8 bytes: three-byte characters hit it at a third of the length.
    expect(parsePassport("€".repeat(MAX_PASSPORT_BYTES / 3 + 1))).toEqual({
      ok: false,
      code: "too_large",
    });
    expect(parsePassport(42 as unknown as string)).toEqual({ ok: false, code: "invalid_json" });
  });

  it("a file edited by hand fails verification; an own __proto__ key is rejected before parsing", () => {
    const passport = sealed();
    // The permit's business hours start one hour earlier: the rule no longer matches its address.
    const edited = exportPassport(passport).replace('"from": 9', '"from": 8');
    expect(edited).not.toBe(exportPassport(passport));
    const parsed = parsePassport(edited);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(verifyPassport(parsed.value, { verifier: TEST_VERIFIER }).valid).toBe(false);
    const polluted = parsePassport('{"__proto__": {"polluted": true}, "version": "passport-v1"}');
    expect(polluted.ok).toBe(true);
    if (polluted.ok) {
      expect(verifyPassport(polluted.value, { verifier: TEST_VERIFIER }).failures[0]?.code).toBe(
        "invalid_passport",
      );
    }
    expect(Object.hasOwn(Object.prototype, "polluted")).toBe(false);
  });
});
