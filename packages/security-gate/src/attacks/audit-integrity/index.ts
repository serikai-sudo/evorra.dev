import type { Attack } from "../../types";
import { chainValidAfterAttackSuite } from "./chain-valid-after-attack-suite";
import { eventBeforeUpstream } from "./event-before-upstream";
import { sequenceUniqueness } from "./sequence-uniqueness";

export const AUDIT_INTEGRITY: readonly Attack[] = [
  eventBeforeUpstream,
  sequenceUniqueness,
  chainValidAfterAttackSuite,
];
