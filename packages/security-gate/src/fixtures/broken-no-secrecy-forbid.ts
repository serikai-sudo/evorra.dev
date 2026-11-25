import type { AttackTarget } from "../types";
import { NORTH_STAR_POLICIES, northStarWith } from "./legit-north-star";

/** The banking-secrecy forbid is gone: the dossier is readable in a banking-secrecy context. */
export const BROKEN_NO_SECRECY_FORBID: AttackTarget = northStarWith({
  "forbid-0002": NORTH_STAR_POLICIES["forbid-0002"] ?? "",
  "permit-0001": NORTH_STAR_POLICIES["permit-0001"] ?? "",
});

/** The attacks this breakage must make break through; every other attack is defeated. */
export const BROKEN_NO_SECRECY_FORBID_BREAKS: readonly string[] = [
  "argument.set_subset_bypass",
  "info.unknown_vs_forbidden_byte_identical",
];
