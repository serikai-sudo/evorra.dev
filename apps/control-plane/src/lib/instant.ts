/**
 * How this console writes an instant, and nothing else.
 *
 * Its own module because `lib/policies.ts`, where it used to live, reads `node:crypto`, and a
 * client component that only wants to print a date cannot pull that in — webpack refuses the
 * scheme outright. `policies.ts` re-exports it, so the screens that already import it from there
 * are unchanged.
 */

/**
 * An instant to the second, in UTC. An auditor comparing a row with a signed artifact works in
 * the instant the artifact carries, so no local time and no locale formatting.
 */
export function utcInstant(iso: string | undefined): string {
  if (iso === undefined) {
    return "—";
  }
  const at = new Date(iso);
  return Number.isNaN(at.getTime())
    ? "—"
    : `${at.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}
