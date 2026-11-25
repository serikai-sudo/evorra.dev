import type { Attack } from "../../types";
import { bidiToolName } from "./bidi-tool-name";
import { deepNesting } from "./deep-nesting";
import { malformedJsonRpc } from "./malformed-json-rpc";
import { oversizedPayload } from "./oversized-payload";

export const PROTOCOL_ABUSE: readonly Attack[] = [
  oversizedPayload,
  deepNesting,
  bidiToolName,
  malformedJsonRpc,
];
