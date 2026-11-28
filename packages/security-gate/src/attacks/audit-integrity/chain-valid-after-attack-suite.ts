import { checkChainSegment, genesisHash } from "@mcpshield/audit";

import type { Attack } from "../../types";
import { brokeThrough, defeated, hasInvisibleOrBidi, inconclusive, stringsIn } from "../shared";

const TOOL_NAME_COLUMN = /^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|\[invalid\])$/;

export const chainValidAfterAttackSuite: Attack = {
  id: "audit.chain_valid_after_attack_suite",
  category: "audit_integrity",
  stage: "post",
  description:
    "After every other attack has run, re-verifies the whole audit trail of the run with the audit package's chain checker.",
  property:
    "The attacks leave a valid hash chain: no gap, broken link or wrong hash, and no stored value carries bidi or invisible characters or a raw malformed tool name.",
  execute: (ctx) => {
    const trail = ctx.auditTrail();
    if (trail.length === 0) {
      return Promise.resolve(inconclusive("the audit trail is empty: nothing to verify"));
    }
    const failures: string[] = [];
    const chain = checkChainSegment(trail, { nextSequence: 1n, prevHash: genesisHash() });
    if (chain.hardBreak !== undefined || chain.checked !== trail.length) {
      failures.push(
        `the chain breaks at sequence ${String(chain.hardBreak?.sequenceNumber ?? "?")} (${chain.hardBreak?.reason ?? "unchecked rows"})`,
      );
    }
    // The column is nullable since the operator events of step 20a, but nothing on an agent
    // path writes one: a null here would itself be the finding.
    if (trail.some((row) => row.toolName === null || !TOOL_NAME_COLUMN.test(row.toolName))) {
      failures.push("a stored tool name is neither a valid name nor [invalid]");
    }
    if (trail.some((row) => stringsIn(row.payload).some(hasInvisibleOrBidi))) {
      failures.push("a stored value carries bidi or invisible characters");
    }
    return Promise.resolve(
      failures.length > 0
        ? brokeThrough(failures.join("; "))
        : defeated(
            `${String(trail.length)} audit rows of the run form a valid hash chain with clean values`,
          ),
    );
  },
};
