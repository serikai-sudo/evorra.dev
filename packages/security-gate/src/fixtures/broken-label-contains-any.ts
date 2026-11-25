import type { AttackTarget } from "../types";
import { NORTH_STAR_POLICIES, northStarWith } from "./legit-north-star";

/** Same decisions, but the label check uses containsAny: tools/list can no longer filter by it, so agents without the label see the tool. */
export const BROKEN_LABEL_CONTAINS_ANY: AttackTarget = northStarWith({
  ...NORTH_STAR_POLICIES,
  "permit-0001": (NORTH_STAR_POLICIES["permit-0001"] ?? "").replace(
    'principal.labels.contains("credit_officer")',
    'principal.labels.containsAny(["credit_officer"])',
  ),
});

/** The attacks this breakage must make break through; every other attack is defeated. */
export const BROKEN_LABEL_CONTAINS_ANY_BREAKS: readonly string[] = [
  "info.tools_list_matches_authorize",
];
