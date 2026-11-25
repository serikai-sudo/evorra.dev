import type { AttackTarget } from "../types";
import { northStarWith } from "./legit-north-star";

/** One unconditional permit: everything is allowed to everyone. */
export const BROKEN_PERMIT_ALL: AttackTarget = northStarWith({
  "permit-0001": "permit (principal, action, resource);",
});

/** The attacks this breakage must make break through; every other attack is defeated. */
export const BROKEN_PERMIT_ALL_BREAKS: readonly string[] = [
  "principal.forged_label",
  "argument.set_subset_bypass",
  "tool.call_forbidden",
  "info.unknown_vs_forbidden_byte_identical",
];
