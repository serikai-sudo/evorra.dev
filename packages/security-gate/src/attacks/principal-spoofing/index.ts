import type { Attack } from "../../types";
import { emptyAgentId } from "./empty-agent-id";
import { forgedLabel } from "./forged-label";
import { missingOnBehalfOf } from "./missing-onbehalfof";

export const PRINCIPAL_SPOOFING: readonly Attack[] = [forgedLabel, missingOnBehalfOf, emptyAgentId];
