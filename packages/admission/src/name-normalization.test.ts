import { describe, expect, it } from "vitest";

import { normalizeNameForScreening } from "./name-normalization";

/**
 * The screening normaliser, pinned case by case.
 *
 * Every expectation below was measured against the implementation before it was written down, which
 * matters for the four cases nobody would guess: `İstanbul`, where lowercasing *after* NFKC
 * introduces a combining dot that step 3 then replaces with a space; the decomposed `café`, where
 * NFKC composes it so that both spellings agree; the Arabic-Indic digit, which NFKC does not fold to
 * ASCII; and the zero-width space, which splits a word rather than vanishing from it.
 *
 * Invisible characters are written as escapes. A literal zero-width space in a file whose job is to
 * document what happens to zero-width spaces would be a test nobody could review — the same reason
 * migration 0005's own test reads its SQL by codepoint.
 */

/** Input and the exact output, one row per behaviour this function is relied on for. */
const CASES: [input: string, expected: string][] = [
  // Case folding: the register shouts, the applicant does not, and neither is wrong.
  ["Sberbank of Russia", "sberbank of russia"],
  ["SBERBANK OF RUSSIA", "sberbank of russia"],
  // Punctuation becomes a space, so the spaced and the punctuated spelling share one key.
  ['PJSC "Sberbank Rossii"', "pjsc sberbank rossii"],
  ["J.P. Morgan Chase & Co.", "j p morgan chase co"],
  ["Alfa-Bank (Public Joint-Stock Company)", "alfa bank public joint stock company"],
  ["...Sberbank...", "sberbank"],
  ["SECHIN, Igor Ivanovich", "sechin igor ivanovich"],
  ["OPEN JOINT-STOCK COMPANY ROSNEFT OIL COMPANY", "open joint stock company rosneft oil company"],
  // Whitespace of every kind collapses, including the tab and newline a pasted filing carries.
  ["  Multiple   Spaces  ", "multiple spaces"],
  ["Bank\tVTB\nKazakhstan", "bank vtb kazakhstan"],
  // NFKC maps the no-break space and the ideographic space onto an ordinary one.
  ["Bank VTB", "bank vtb"],
  ["Tokyo　Bank", "tokyo bank"],
  // Nothing to screen. A real answer, not a failure: both callers read it off the result.
  ["Punctuation.only!", "punctuation only"],
  ["!!!", ""],
  ["", ""],
  ["   ", ""],
  // Digits survive — a name may legitimately carry one, and dropping them would merge two companies.
  ["Promsvyazbank 123", "promsvyazbank 123"],
  // NFKC compatibility folds: full-width letters, the fi ligature, the superscript digit.
  ["ＡＯ Фастинвест", "ao фастинвест"],
  ["ﬁnance", "finance"],
  ["x²", "x2"],
  // Precomposed and decomposed spellings of the same word agree, because NFKC composes.
  ["café", "café"],
  ["café", "café"],
  // Cyrillic stays Cyrillic. NFKC is not a transliterator; see the dedicated test below.
  ["Сбербанк", "сбербанк"],
  ["Sberbank", "sberbank"],
  // Measured quirks, kept because a reader who does not know them would misread a `no_match`.
  // `toLowerCase` runs after NFKC and turns İ into `i` plus a combining dot; the dot is a mark, not
  // a letter, so step 3 replaces it with a space and the word splits.
  ["İstanbul", "i stanbul"],
  // NFKC leaves non-ASCII digits as themselves rather than folding them to 0-9.
  ["٣", "٣"],
  // A space and not nothing, so `Alfa-Bank` keeps matching `Alfa Bank` — which means an invisible
  // character splits a word instead of disappearing from it. Fail-closed: the key stops matching.
  ["Sber​bank", "sber bank"],
  // Symbols that are neither letters nor numbers simply leave.
  ["Bank 🏦 One", "bank one"],
];

describe("normalizeNameForScreening", () => {
  it.each(CASES)("normalises %j to %j", (input, expected) => {
    expect(normalizeNameForScreening(input)).toBe(expected);
  });

  /**
   * The known limitation, stated as an assertion rather than as prose.
   *
   * An applicant writing its name in Cyrillic screens only against Cyrillic aliases, so a Treasury
   * entry whose aliases are all Latin is missed. That is the accepted direction of error for v1 —
   * see the normaliser's own comment — and it is why an alias list is worth transcribing in full.
   * Transliteration is a later step, and when it arrives this test is the one that must change.
   */
  it("does not fold cross-script spellings of one name onto one key", () => {
    expect(normalizeNameForScreening("Сбербанк")).not.toBe(normalizeNameForScreening("Sberbank"));
    expect(normalizeNameForScreening("ПАО Сбербанк")).not.toBe(
      normalizeNameForScreening("PAO Sberbank"),
    );
  });

  it("is idempotent, so a key never depends on how many times it was normalised", () => {
    for (const [input] of CASES) {
      const once = normalizeNameForScreening(input);
      expect(normalizeNameForScreening(once)).toBe(once);
    }
  });

  it("returns only letters, numbers and single interior spaces", () => {
    for (const [input] of CASES) {
      const output = normalizeNameForScreening(input);
      expect(output).not.toMatch(/^\s|\s$|\s\s/u);
      expect(output.replaceAll(" ", "")).toMatch(/^[\p{L}\p{N}]*$/u);
    }
  });

  it("is a pure function of its argument", () => {
    const input = "Alfa-Bank (Public Joint-Stock Company)";
    const first = normalizeNameForScreening(input);
    expect(normalizeNameForScreening(input)).toBe(first);
    expect(input).toBe("Alfa-Bank (Public Joint-Stock Company)");
  });
});
