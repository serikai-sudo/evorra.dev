import type { AnyPassport, ParseResult, Passport, PassportV2 } from "./types";

/**
 * The passport as a file. `exportPassport` writes readable JSON with the sections in their
 * documented order and nested keys in canonical (code-unit) order, so the bytes are a function
 * of the content alone. Integrity is computed over canonical JSON, so the key order of a file a
 * regulator receives does not matter to `verifyPassport`; `parsePassport` only parses.
 */

export const SECTION_ORDER = [
  "version",
  "requirement",
  "ir",
  "irId",
  "layers",
  "consistency",
  "attacks",
  "producedAt",
  "digests",
  "signature",
] as const satisfies readonly (keyof Passport)[];

/** 16 MiB of UTF-8: far above a real passport, far below what a parser must be fed blindly. */
export const MAX_PASSPORT_BYTES = 16 * 1024 * 1024;

/** A copy with keys in code-unit order (the order `canonicalJson` uses) on null prototypes. */
function sortedKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortedKeys);
  }
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const ordered = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(record).sort()) {
      const member = record[key];
      if (member !== undefined) {
        Object.defineProperty(ordered, key, {
          value: sortedKeys(member),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return ordered;
  }
  return value;
}

/**
 * A v2 file carries the nested documents between the producer's own artefacts and the dating, so
 * a reader meets the policy, then its proofs, then the signature over all of them.
 */
export const SECTION_ORDER_V2 = [
  "version",
  "requirement",
  "ir",
  "irId",
  "layers",
  "consistency",
  "attacks",
  "coverage",
  "attestations",
  "toolManifest",
  "checkpoint",
  "policyVersion",
  "producedAt",
  "digests",
  "signature",
] as const satisfies readonly (keyof PassportV2)[];

/**
 * The passport as the file handed to the regulator (UTF-8 JSON, two-space indentation). The order
 * follows the document's own version, so a v2 file is not written with v1's sections and a v1
 * file gains no empty ones; absent sections are omitted rather than written as null.
 */
export function exportPassport(passport: AnyPassport): string {
  const order: readonly string[] =
    passport.version === "passport-v2" ? SECTION_ORDER_V2 : SECTION_ORDER;
  const ordered = Object.create(null) as Record<string, unknown>;
  const source = passport as Readonly<Record<string, unknown>>;
  for (const key of order) {
    const value: unknown = source[key];
    if (value !== undefined) {
      ordered[key] = sortedKeys(value);
    }
  }
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

/** Parses a passport file into plain data for `verifyPassport`. Never throws. */
export function parsePassport(text: string): ParseResult {
  if (typeof text !== "string") {
    return { ok: false, code: "invalid_json" };
  }
  if (text.length > MAX_PASSPORT_BYTES || Buffer.byteLength(text, "utf8") > MAX_PASSPORT_BYTES) {
    return { ok: false, code: "too_large" };
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, code: "invalid_json" };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, code: "not_an_object" };
  }
  return { ok: true, value };
}
