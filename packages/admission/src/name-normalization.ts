/**
 * Prepares a legal name for exact-after-normalisation screening against a sanctions list.
 *
 * Deliberately not fuzzy. OFAC v1 screening is one-way: `no_match` is not a clearance — another
 * spelling of the same name might be on the list and this normaliser would not have seen it — it is
 * only what this normaliser says about the spelling it was handed. False negatives are the acceptable
 * error here; a false positive freezes a compliant bank over a typo, and the person it blocks has no
 * way to argue with a match. Fuzzy distance and cross-script variants are a later step.
 *
 * Four steps, in order, each because the one before it cannot do this job:
 *
 * 1. NFKC, so compatibility forms collapse onto the characters they stand for: the full-width `ＡＯ`
 *    a Cyrillic keyboard or a scanned filing produces becomes the ASCII `AO`. NFC would leave them
 *    apart, and the Treasury list is written in plain ASCII.
 * 2. Lowercase, because the register writes `JOINT STOCK COMPANY ALFA-BANK` and an applicant writes
 *    `Joint Stock Company Alfa-Bank`, and neither is wrong.
 * 3. Everything that is not a letter, a number or whitespace becomes one space. `J.P. Morgan` and
 *    `JP Morgan` are the same company and must fold to the same key; so are `Alfa-Bank` and
 *    `Alfa Bank`. A space, not nothing, so that `Alfa-Bank` does not become `alfabank` and stop
 *    matching the spaced form.
 * 4. Runs of whitespace collapse to one space and the ends are trimmed, which is the only thing that
 *    makes step 3 safe to apply blindly: it leaves its own double spaces behind.
 *
 * Returns the empty string for input that is only punctuation or whitespace. That is a real answer,
 * not a failure: the collector refuses such an input before it reaches the index, and the index
 * builder refuses a seed name that normalises away. Neither assumption is made here — a normaliser
 * that threw would make both callers handle an exception to learn something they can read off the
 * result.
 *
 * Known limit, asserted by its own test rather than left to this comment: NFKC does not
 * transliterate. `Сбербанк` and `Sberbank` normalise to two different keys and will not match each
 * other, so a Cyrillic spelling only screens against a Cyrillic alias.
 */
export function normalizeNameForScreening(name: string): string {
  return name
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]+/gu, " ")
    .replace(/\s+/gu, " ")
    .trim();
}
