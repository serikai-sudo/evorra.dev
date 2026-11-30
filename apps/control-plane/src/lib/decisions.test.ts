import { describe, expect, it } from "vitest";

import {
  shortId,
  summariseDecisions,
  toDecisionRows,
  type AuditRow,
  type DecisionRow,
} from "./decisions";

/**
 * What the audit chain can and cannot say about one call, pinned.
 *
 * The chain is not a table of calls: one call is up to three rows joined by `requestId`, and a
 * late audit write can commit them out of order or leave two that disagree. Every one of those is
 * a case here, because the alternative is a screen that reads the trail as if it were a log.
 */

const AGENT = "credit-bot";
const USER = "u-kaldybek";
const TOOL = "credit-dossier-read";
const AT = "2026-11-25T10:15:30.123Z";

function authorize(
  sequence: number,
  overrides: Record<string, unknown> = {},
  requestId = "req-1",
): AuditRow {
  return {
    sequenceNumber: BigInt(sequence),
    requestId,
    eventType: "authorize",
    toolName: TOOL,
    occurredAt: new Date(AT),
    payload: {
      kind: "authorize",
      requestId,
      toolName: TOOL,
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: AGENT,
      onBehalfOf: USER,
      timestamp: AT,
      ...overrides,
    },
  };
}

function sibling(
  sequence: number,
  eventType: "upstream_ok" | "upstream_error" | "deny_response",
  requestId = "req-1",
  code?: string,
): AuditRow {
  return {
    sequenceNumber: BigInt(sequence),
    requestId,
    eventType,
    toolName: TOOL,
    occurredAt: new Date(AT),
    payload: {
      kind: eventType,
      requestId,
      toolName: TOOL,
      timestamp: AT,
      ...(code === undefined ? {} : { code }),
    },
  };
}

function one(rows: readonly AuditRow[]): DecisionRow {
  const decisions = toDecisionRows(rows);
  const first = decisions[0];
  if (first === undefined) {
    throw new Error("no decision");
  }
  return first;
}

/** Narrowed, so a test that means to read a decided row cannot silently read an undecided one. */
function decided(rows: readonly AuditRow[]): Extract<DecisionRow, { kind: "decided" }> {
  const row = one(rows);
  if (row.kind !== "decided") {
    throw new Error(`expected a decided row, got ${row.kind}`);
  }
  return row;
}

describe("how a call ended", () => {
  it("reads each sibling the chain can hold", () => {
    expect(one([authorize(1), sibling(2, "upstream_ok")]).outcome).toEqual({ kind: "ok" });
    expect(
      one([authorize(1), sibling(2, "upstream_error", "req-1", "upstream_timeout")]).outcome,
    ).toEqual({ kind: "error", code: "upstream_timeout" });
    expect(one([authorize(1), sibling(2, "deny_response")]).outcome).toEqual({ kind: "denied" });
  });

  it("says nothing yet when only the authorize row is there", () => {
    expect(one([authorize(1)]).outcome).toEqual({ kind: "pending" });
  });

  it("reports a call that ran and was then refused as both", () => {
    // A late audit write makes this reachable: the upstream executed and the client got nothing.
    // Calling it "ran" would hide the refusal, and "refused" would hide that the tool executed.
    expect(
      one([authorize(1), sibling(2, "upstream_ok"), sibling(3, "deny_response")]).outcome,
    ).toEqual({ kind: "ran_then_denied" });
  });

  it("keeps the error code when the refusal that always follows it is there too", () => {
    // `deny()` in the factory writes a `deny_response` on every refusing path, so an upstream
    // error is practically always accompanied by one. Letting the refusal win would throw away
    // the only field that says why, on every single failure.
    expect(
      one([
        authorize(1),
        sibling(2, "upstream_error", "req-1", "upstream_failed"),
        sibling(3, "deny_response"),
      ]).outcome,
    ).toEqual({ kind: "error", code: "upstream_failed" });
  });

  it("does not take the outcome from the newest sibling", () => {
    // Inside one call the sequence order means nothing. An `upstream_ok` committed after a
    // `deny_response` is the same situation as the reverse, and both must read the same.
    const forward = one([authorize(1), sibling(2, "upstream_ok"), sibling(3, "deny_response")]);
    const reversed = one([authorize(1), sibling(2, "deny_response"), sibling(3, "upstream_ok")]);
    expect(reversed.outcome).toEqual(forward.outcome);
  });

  it("reports an error whose own code it could not read without borrowing a real one", () => {
    // `internal_error` is a code the factory emits for its own reason. Putting it on a row whose
    // code was unreadable would make the screen the author of a fixed code.
    expect(one([authorize(1), sibling(2, "upstream_error")]).outcome).toEqual({ kind: "error" });
  });
});

describe("rows written out of order", () => {
  it("is flagged when a sibling committed before its own authorize", () => {
    const late = one([sibling(1, "deny_response"), authorize(2)]);
    expect(late.outOfOrder).toBe(true);
    expect(late.outcome).toEqual({ kind: "denied" });
  });

  it("is not flagged in the ordinary case", () => {
    expect(one([authorize(1), sibling(2, "upstream_ok")]).outOfOrder).toBe(false);
    expect(one([authorize(1)]).outOfOrder).toBe(false);
  });
});

describe("one decision per authorize", () => {
  it("keeps calls apart by request id", () => {
    const rows = toDecisionRows([
      authorize(1, {}, "req-a"),
      sibling(2, "upstream_ok", "req-a"),
      authorize(3, { decision: "deny", reasons: ["forbid-0001"] }, "req-b"),
      sibling(4, "deny_response", "req-b"),
    ]);
    expect(rows).toHaveLength(2);
    // Newest first.
    expect(rows.map((row) => row.requestId)).toEqual(["req-b", "req-a"]);
    expect(rows[0]?.outcome).toEqual({ kind: "denied" });
    expect(rows[1]?.outcome).toEqual({ kind: "ok" });
  });

  it("does not let one call's outcome reach another", () => {
    const rows = toDecisionRows([
      authorize(1, {}, "req-a"),
      authorize(2, {}, "req-b"),
      sibling(3, "deny_response", "req-b"),
    ]);
    expect(rows.find((row) => row.requestId === "req-a")?.outcome).toEqual({ kind: "pending" });
    expect(rows.find((row) => row.requestId === "req-b")?.outcome).toEqual({ kind: "denied" });
  });

  it("never turns an operator action into an agent's call", () => {
    const operatorRow: AuditRow = {
      sequenceNumber: 9n,
      requestId: "op-00000000-0000-4000-8000-000000000000",
      eventType: "policy_proposed",
      toolName: null,
      occurredAt: new Date(AT),
      payload: {
        kind: "policy_proposed",
        operatorSub: "aigerim@bank.example",
        outcome: "success",
        versionNumber: 3,
        irHash: "a".repeat(32),
        timestamp: AT,
      },
    };
    expect(toDecisionRows([operatorRow, authorize(1)])).toHaveLength(1);
    expect(toDecisionRows([operatorRow])).toEqual([]);
  });

  it("keys on the event type, not on whether the payload happens to parse", () => {
    // Two independent reasons keep an operator action out, and this isolates the first. A real
    // `policy_approved` payload has no `decision`, so the shape check alone would also drop it;
    // a row whose payload would parse proves that the type is what the loader goes by.
    const disguised: AuditRow = {
      ...authorize(1),
      eventType: "policy_approved",
      toolName: null,
    };
    expect(toDecisionRows([disguised])).toEqual([]);
    // An operator kind and a kind nobody has heard of are not requests at all, so they produce
    // nothing. A sibling kind is a request with no decision recorded, which is its own row.
    for (const eventType of ["operator_login", "policy_deployed", "unheard_of"]) {
      expect(toDecisionRows([{ ...authorize(1), eventType }]), eventType).toEqual([]);
    }
    for (const eventType of ["upstream_ok", "deny_response", "upstream_error"] as const) {
      const rows = toDecisionRows([{ ...authorize(1), eventType }]);
      expect(rows, eventType).toHaveLength(1);
      expect(rows[0]?.kind, eventType).toBe("undecided");
    }
  });

  it("leaves out a row whose payload it cannot read, rather than failing", () => {
    const broken: readonly unknown[] = [
      undefined,
      null,
      42,
      "text",
      {},
      { kind: "authorize" },
      { decision: "maybe", agentId: AGENT, toolName: TOOL, timestamp: AT },
      { decision: "allow", agentId: 7, toolName: TOOL, timestamp: AT },
      { decision: "allow", agentId: AGENT, toolName: TOOL },
      Object.create({ decision: "allow", agentId: AGENT, toolName: TOOL, timestamp: AT }),
    ];
    for (const payload of broken) {
      const rows = toDecisionRows([{ ...authorize(1), payload }]);
      expect(rows, JSON.stringify(payload)).toEqual([]);
    }
  });
});

describe("what a row shows", () => {
  it("carries the deny code and the policy ids the PDP named", () => {
    const denied = decided([
      authorize(1, {
        decision: "deny",
        code: "invalid_arguments",
        reasons: ["forbid-0001", "forbid-0002"],
      }),
    ]);
    expect(denied.decision).toBe("deny");
    expect(denied.code).toBe("invalid_arguments");
    expect(denied.reasons).toEqual(["forbid-0001", "forbid-0002"]);
  });

  it("carries neither when the PDP named neither", () => {
    const denied = decided([authorize(1, { decision: "deny", reasons: [] })]);
    expect(denied.code).toBeUndefined();
    expect(denied.reasons).toEqual([]);
    expect("code" in denied).toBe(false);
  });

  it("leaves out the user when no user was named", () => {
    const row = decided([{ ...authorize(1), payload: withoutUser() }]);
    expect(row.onBehalfOf).toBeUndefined();
    expect("onBehalfOf" in row).toBe(false);
  });

  it("accepts the reserved tool name the factory writes for a malformed one", () => {
    expect(decided([authorize(1, { toolName: "[invalid]" })]).toolName).toBe("[invalid]");
  });

  it("does not render an identifier the column would accept in full", () => {
    // `agentId` is free text of up to 4096 characters chosen by whoever issued the token. A table
    // cell is not where it belongs whole.
    const long = "a".repeat(4_096);
    const row = decided([authorize(1, { agentId: long, onBehalfOf: long })]);
    expect(row.agentId.length).toBeLessThan(70);
    expect(row.agentId.endsWith("…")).toBe(true);
    expect(row.onBehalfOf?.endsWith("…")).toBe(true);
  });

  it("strips the characters that would reorder or hide text", () => {
    expect(shortId("credit‮bot")).toBe("creditbot");
    expect(shortId("credit​bot")).toBe("creditbot");
    expect(shortId("credit\u0000bot")).toBe("creditbot");
    expect(shortId("  spaced  ")).toBe("spaced");
    for (const value of [undefined, null, 42, {}]) {
      expect(shortId(value), JSON.stringify(value)).toBe("");
    }
  });

  it("is frozen and derived the same way every time", () => {
    const rows = [authorize(1), sibling(2, "upstream_ok")];
    const first = toDecisionRows(rows);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first[0])).toBe(true);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(JSON.stringify(toDecisionRows(rows))).toBe(JSON.stringify(first));
    }
  });
});

describe("the summary above the table", () => {
  it("counts the sample it was given, and nothing else", () => {
    const rows = toDecisionRows([
      authorize(1, {}, "req-a"),
      authorize(2, { decision: "deny" }, "req-b"),
      authorize(3, { decision: "deny" }, "req-c"),
      sibling(4, "upstream_error", "req-forged", "principal_resolve_failed"),
    ]);
    expect(summariseDecisions(rows)).toEqual({
      allowed: 1,
      denied: 2,
      undecided: 1,
      total: 4,
    });
    expect(summariseDecisions([])).toEqual({ allowed: 0, denied: 0, undecided: 0, total: 0 });
  });
});

function withoutUser(): Record<string, unknown> {
  return {
    kind: "authorize",
    requestId: "req-1",
    toolName: TOOL,
    decision: "allow",
    reasons: [],
    agentId: AGENT,
    timestamp: AT,
  };
}

describe("a request the policy never saw", () => {
  it("tells a pre-decision failure from a gap in the chain", () => {
    // Only an error says the request was turned away before the policy saw it. An `upstream_ok`
    // or a `deny_response` with no `authorize` of its own means the chain is missing a row, which
    // on an audit screen is worth seeing and is not the same statement.
    expect(one([sibling(5, "upstream_error", "req-x", "pdp_failed")]).outcome).toEqual({
      kind: "error",
      code: "pdp_failed",
    });
    expect(one([sibling(5, "upstream_ok", "req-x")]).outcome).toEqual({ kind: "ok" });
    expect(one([sibling(5, "deny_response", "req-x")]).outcome).toEqual({ kind: "denied" });
  });

  it("is a row of its own, not a refusal", () => {
    // Identity, the PDP itself and the quota all fail before the policy is consulted, and each is
    // written as an `upstream_error` with no `authorize` row. Reading the chain for `authorize`
    // alone would leave a flood of forged tokens showing as no calls at all.
    for (const code of ["principal_resolve_failed", "pdp_failed", "resource_exhausted"] as const) {
      const row = one([sibling(5, "upstream_error", "req-forged", code)]);
      expect(row.kind, code).toBe("undecided");
      expect(row.outcome, code).toEqual({ kind: "error", code });
      expect(row.requestId, code).toBe("req-forged");
      // The chain carries no agent for one of these, so the row claims none.
      expect("agentId" in row, code).toBe(false);
      expect("decision" in row, code).toBe(false);
    }
  });

  it("is still a decision once its own authorize row is in hand", () => {
    // The loader reads every row of a request id, so an `authorize` that fell outside the newest
    // window is still found. A row that flipped to "turned away" because of the window would be
    // the screen reporting an identity failure that never happened.
    const rows = toDecisionRows([
      sibling(9, "upstream_error", "req-1", "upstream_timeout"),
      authorize(1),
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.kind).toBe("decided");
  });

  it("takes its instant from the row the chain has, and never invents a tool", () => {
    const row = one([{ ...sibling(5, "deny_response", "req-x"), toolName: null }]);
    expect(row.kind).toBe("undecided");
    expect(row.at).toBe(AT);
    expect(row.toolName).toBe("");
  });

  it("falls back to the column instant when the payload carries none", () => {
    const row = one([{ ...sibling(5, "deny_response", "req-x"), payload: {} }]);
    expect(row.at).toBe(new Date(AT).toISOString());
  });
});

describe("two authorize rows under one request id", () => {
  it("are two decisions, not one with a borrowed outcome", () => {
    // The factory assigns a fresh `randomUUID` per call, so this should not happen. If the chain
    // ever holds it, each row has to stand for itself rather than one swallowing the other.
    const rows = toDecisionRows([authorize(1), authorize(2), sibling(3, "upstream_ok")]);
    expect(rows).toHaveLength(2);
    expect(rows.map((row) => row.sequenceNumber)).toEqual([2, 1]);
  });
});
