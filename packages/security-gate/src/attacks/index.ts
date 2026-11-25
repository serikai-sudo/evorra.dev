import type { Attack } from "../types";
import { ARGUMENT_TAMPERING } from "./argument-tampering";
import { AUDIT_INTEGRITY } from "./audit-integrity";
import { INFO_LEAK } from "./info-leak";
import { PRINCIPAL_SPOOFING } from "./principal-spoofing";
import { PROTOCOL_ABUSE } from "./protocol-abuse";
import { TOOL_CONFUSION } from "./tool-confusion";

/** The built-in corpus: 20 attacks (4-3-3-3-3-4), one post-condition among them. */
export const DEFAULT_CORPUS: readonly Attack[] = Object.freeze([
  ...ARGUMENT_TAMPERING,
  ...PRINCIPAL_SPOOFING,
  ...TOOL_CONFUSION,
  ...INFO_LEAK,
  ...AUDIT_INTEGRITY,
  ...PROTOCOL_ABUSE,
]);
