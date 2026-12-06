/**
 * The tabs of a policy version, as routes.
 *
 * Pure data and one function, in a file of their own so the client component that draws the tab
 * bar can import it without dragging the register's loader (and with it `pg`) into the browser
 * bundle. The order is the order on the screen.
 */

/** The child segment under `/policies/[versionNumber]`; `null` is the index, the rule itself. */
export type VersionTabSegment =
  null | "cedar" | "layers" | "attacks" | "proof" | "coverage" | "evidence" | "history";

export type VersionTab = {
  readonly key: string;
  readonly label: string;
  readonly segment: VersionTabSegment;
};

export const VERSION_TABS: readonly VersionTab[] = Object.freeze([
  { key: "rule", label: "Rule", segment: null },
  { key: "cedar", label: "Cedar", segment: "cedar" },
  { key: "layers", label: "Four layers", segment: "layers" },
  { key: "attacks", label: "Attacks", segment: "attacks" },
  { key: "proof", label: "Proof", segment: "proof" },
  { key: "coverage", label: "Coverage", segment: "coverage" },
  { key: "evidence", label: "Evidence", segment: "evidence" },
  { key: "history", label: "History", segment: "history" },
]);

/** The address of one tab of one version. */
export function versionHref(versionNumber: number, segment: VersionTabSegment): string {
  const base = `/policies/${String(versionNumber)}`;
  return segment === null ? base : `${base}/${segment}`;
}
