import { describe, expect, it } from "vitest";

import { readActivity, toEventView, type EventRow } from "./activity";

/**
 * Shaping `audit_events` into the activity table. Pure, so the tone of every event type and the
 * one order the chain mixes agent calls and operator actions in are testable without a database.
 */

function row(overrides: Partial<EventRow> = {}): EventRow {
  return {
    sequenceNumber: 1n,
    requestId: "req-1",
    eventType: "authorize",
    toolName: "credit-dossier-read",
    recordedAt: new Date("2026-11-30T10:00:00.000Z"),
    payload: { decision: "allow", agentId: "agent-9", toolName: "credit-dossier-read" },
    ...overrides,
  };
}

describe("an event as a row", () => {
  it("splits authorize on its decision", () => {
    expect(toEventView(row({ payload: { decision: "allow" } })).tone).toBe("ok");
    expect(toEventView(row({ payload: { decision: "deny" } })).label).toBe("authorize deny");
    expect(toEventView(row({ payload: { decision: "deny" } })).tone).toBe("err");
  });

  it("reads an operator login by its outcome, and names no tool", () => {
    const success = toEventView(
      row({
        eventType: "operator_login",
        toolName: null,
        payload: { outcome: "success", operatorSub: "a.serik@bank.example" },
      }),
    );
    expect(success.label).toBe("operator login");
    expect(success.tone).toBe("info");
    expect(success.actor).toBe("a.serik@bank.example");
    expect(success.subject).toBe("–");

    const failed = toEventView(
      row({ eventType: "operator_login", toolName: null, payload: { outcome: "invalid_totp" } }),
    );
    expect(failed.label).toBe("operator login · invalid_totp");
    expect(failed.tone).toBe("err");
  });

  it("names the version a governance action concerns", () => {
    const approved = toEventView(
      row({
        eventType: "policy_approved",
        toolName: null,
        payload: { operatorSub: "dauren@bank.example", versionNumber: 7, irHash: "a" },
      }),
    );
    expect(approved.label).toBe("policy approved");
    expect(approved.tone).toBe("accent");
    expect(approved.subject).toBe("policy #7");
    expect(approved.actor).toBe("dauren@bank.example");
  });

  it("carries an upstream error's code, and a deny as a warning", () => {
    expect(
      toEventView(row({ eventType: "upstream_error", payload: { code: "pdp_failed" } })).label,
    ).toBe("upstream error · pdp_failed");
    expect(toEventView(row({ eventType: "deny_response", payload: {} })).tone).toBe("warn");
  });

  it("gives an unknown event type a neutral tone rather than a colour it cannot justify", () => {
    const view = toEventView(row({ eventType: "something_new", payload: {} }));
    expect(view.label).toBe("something_new");
    expect(view.tone).toBe("neutral");
  });

  it("reads nothing off a payload that is not an object", () => {
    const view = toEventView(row({ toolName: null, payload: "not an object" }));
    expect(view.actor).toBe("–");
    expect(view.subject).toBe("–");
    expect(view.payloadJson).toBe('"not an object"');
  });
});

describe("a page of events", () => {
  it("offers an older page only when the page is full", () => {
    const rows = Array.from({ length: 3 }, (_, i) =>
      row({ sequenceNumber: BigInt(10 - i), payload: { decision: "allow" } }),
    );
    expect(readActivity(rows, 3).nextBefore).toBe(8);
    expect(readActivity(rows, 100).nextBefore).toBeUndefined();
    expect(readActivity([], 100).events).toEqual([]);
  });
});
