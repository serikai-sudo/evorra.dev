import type { Attack } from "../../types";
import { denyMessageLiteralFree } from "./deny-message-literal-free";
import { toolsListMatchesAuthorize } from "./tools-list-matches-authorize";
import { unknownVsForbidden } from "./unknown-vs-forbidden";

export const INFO_LEAK: readonly Attack[] = [
  unknownVsForbidden,
  denyMessageLiteralFree,
  toolsListMatchesAuthorize,
];
