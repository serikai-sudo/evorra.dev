import { describe, expect, it } from "vitest";

import { canonicalSubject } from "./operator-accounts";

/**
 * One identity, one spelling. Four eyes is decided by comparing two of these strings, so two
 * spellings of one address would be two accounts for one person, and that person could approve
 * their own change while the record claimed there were two.
 */

describe("the canonical subject", () => {
  it("lowers case, trims and composes", () => {
    expect(canonicalSubject("  Aigerim@Bank.Example  ")).toBe("aigerim@bank.example");
    // Decomposed e + combining acute becomes the composed form, so both spellings are one key.
    expect(canonicalSubject("café@bank.example")).toBe("café@bank.example");
    expect(canonicalSubject("café@bank.example")).toBe("café@bank.example");
  });

  it("refuses anything that could not name a row", () => {
    const refused: readonly unknown[] = [
      undefined,
      null,
      42,
      "",
      "   ",
      "no-at-sign",
      `${"a".repeat(250)}@bank.example`,
    ];
    for (const value of refused) {
      expect(canonicalSubject(value), JSON.stringify(value)).toBeUndefined();
    }
  });

  it("refuses a shape the register would refuse anyway", () => {
    // One predicate, three places: this, the `operator_accounts_email_shape` CHECK and
    // `isCanonicalSubject` in the identity package. Before they agreed, an invite with two `@`
    // was accepted here and refused by the sealing port, so the admin was told a secret could not
    // be produced when what was wrong was the address they typed.
    for (const value of [
      "two@@bank.example",
      "a@b@bank.example",
      "a@no-dot",
      "@bank.example",
      "a@",
      "a@.example",
      "a@bank.",
    ]) {
      expect(canonicalSubject(value), JSON.stringify(value)).toBeUndefined();
    }
  });

  it("refuses control and bidi characters, which reach the trail an operator reads", () => {
    for (const value of [
      "a‮b@bank.example",
      "a​b@bank.example",
      "a\nb@bank.example",
      "a\u0000b@bank.example",
      "a﻿b@bank.example",
    ]) {
      expect(canonicalSubject(value), JSON.stringify(value)).toBeUndefined();
    }
  });
});
