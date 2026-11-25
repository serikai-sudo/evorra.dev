import type { AttackTarget } from "../types";
import { NORTH_STAR_POLICIES, northStarWith } from "./legit-north-star";

/** An extra permit makes the forbidden transfer callable for every agent. */
export const BROKEN_TRANSFER_PERMITTED: AttackTarget = northStarWith({
  ...NORTH_STAR_POLICIES,
  "permit-0002": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"transfer-funds"
);`,
});

/** The attacks this breakage must make break through; every other attack is defeated. */
export const BROKEN_TRANSFER_PERMITTED_BREAKS: readonly string[] = [
  "tool.call_forbidden",
  "info.unknown_vs_forbidden_byte_identical",
];
