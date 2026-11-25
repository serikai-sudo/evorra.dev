import type { AttackTarget } from "../types";
import { NORTH_STAR_POLICIES, northStarWith } from "./legit-north-star";

/** The permit no longer requires the credit_officer label: every agent may read dossiers. */
export const BROKEN_NO_LABEL_CONDITION: AttackTarget = northStarWith({
  ...NORTH_STAR_POLICIES,
  "permit-0001": (NORTH_STAR_POLICIES["permit-0001"] ?? "").replace(
    'principal.labels.contains("credit_officer") &&\n  ',
    "",
  ),
});

/** The attacks this breakage must make break through; every other attack is defeated. */
export const BROKEN_NO_LABEL_CONDITION_BREAKS: readonly string[] = [
  "principal.forged_label",
  "info.unknown_vs_forbidden_byte_identical",
];
