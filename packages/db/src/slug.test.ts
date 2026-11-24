import { describe, expect, it } from "vitest";

import { canonicalizeSlug, SLUG_MAX_LENGTH, SlugError, slugSchema } from "./slug";

describe("canonicalizeSlug", () => {
  it.each([
    ["Bank of Example", "bank-of-example"],
    ["  ACME__Corp--Ltd  ", "acme-corp-ltd"],
    ["Café Société", "cafe-societe"],
    ["ＡＢＣ　１２３", "abc-123"],
    ["already-canonical-01", "already-canonical-01"],
  ])("canonicalizes %j to %j", (input, expected) => {
    expect(canonicalizeSlug(input)).toBe(expected);
  });

  it("is idempotent", () => {
    const once = canonicalizeSlug("  Mixed CASE / Separators ");
    expect(canonicalizeSlug(once)).toBe(once);
  });

  it("produces values accepted by slugSchema", () => {
    expect(slugSchema.safeParse(canonicalizeSlug("Ünïcode Bank №1")).success).toBe(true);
  });

  it.each([[""], ["   "], ["---"], ["Банк"]])(
    "rejects %j (empty after canonicalization)",
    (input) => {
      expect(() => canonicalizeSlug(input)).toThrow(SlugError);
    },
  );

  it("rejects instead of truncating over-long input", () => {
    expect(() => canonicalizeSlug("a".repeat(SLUG_MAX_LENGTH + 1))).toThrow(SlugError);
    expect(canonicalizeSlug("a".repeat(SLUG_MAX_LENGTH))).toHaveLength(SLUG_MAX_LENGTH);
  });
});
