import { z } from "zod";

export const SLUG_MAX_LENGTH = 63;
export const SLUG_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/** Canonical slug: lowercase ASCII alphanumerics separated by single hyphens. */
export const slugSchema = z.string().min(1).max(SLUG_MAX_LENGTH).regex(SLUG_PATTERN);

export class SlugError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SlugError";
  }
}

const COMBINING_MARKS = /[̀-ͯ]/g;
const NON_ALPHANUMERIC_RUNS = /[^a-z0-9]+/g;
const EDGE_HYPHENS = /^-+|-+$/g;

/**
 * Deterministically canonicalizes free text into a slug.
 * - Unicode compatibility decomposition (NFKD), diacritics removed: "Café" -> "cafe".
 * - Locale-independent lowercasing.
 * - Never truncates silently: input that yields an empty or over-long slug is rejected.
 * Idempotent: canonicalizeSlug(canonicalizeSlug(x)) === canonicalizeSlug(x).
 */
export function canonicalizeSlug(input: string): string {
  const slug = input
    .normalize("NFKD")
    .replace(COMBINING_MARKS, "")
    .toLowerCase()
    .replace(NON_ALPHANUMERIC_RUNS, "-")
    .replace(EDGE_HYPHENS, "");

  if (slug.length === 0) {
    throw new SlugError("Slug is empty after canonicalization; provide an explicit ASCII slug.");
  }
  if (slug.length > SLUG_MAX_LENGTH) {
    throw new SlugError(`Slug exceeds ${String(SLUG_MAX_LENGTH)} characters.`);
  }
  return slug;
}
