import type { Attack } from "../../types";
import { callForbidden } from "./call-forbidden";
import { caseFolding } from "./case-folding";
import { crossArgumentLeak } from "./cross-argument-leak";

export const TOOL_CONFUSION: readonly Attack[] = [callForbidden, crossArgumentLeak, caseFolding];
