import { describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import { EVENT_CODES_COMPLETE, prepareEvent } from "./event";
import { canonicalize } from "./hash";
import type { AuditEvent } from "./types";

const TIME = new Date(Date.UTC(2026, 10, 25, 10, 0, 0, 123));
const ISO = "2026-11-25T10:00:00.123Z";
const DIGEST = "b".repeat(64);

const AUTHORIZE: AuditEvent = {
  kind: "authorize",
  requestId: "7b0e7c52-1c1a-4f0e-9d3a-3f6f3c1d2e4b",
  toolName: "credit-dossier-read",
  decision: "deny",
  reasons: ["forbid-0001"],
  code: "fail_closed",
  agentId: "credit-bot",
  onBehalfOf: "aigerim",
  argumentsDigest: DIGEST,
  timestamp: TIME,
};

describe("prepareEvent", () => {
  it.each<[string, AuditEvent, Record<string, unknown>]>([
    ["authorize", AUTHORIZE, { ...AUTHORIZE, timestamp: ISO }],
    [
      "upstream_ok",
      { kind: "upstream_ok", requestId: "r-1", toolName: "t", timestamp: TIME },
      { kind: "upstream_ok", requestId: "r-1", toolName: "t", timestamp: ISO },
    ],
    [
      "upstream_error",
      {
        kind: "upstream_error",
        requestId: "r-1",
        toolName: "[invalid]",
        code: "request_cancelled",
        timestamp: TIME,
      },
      {
        kind: "upstream_error",
        requestId: "r-1",
        toolName: "[invalid]",
        code: "request_cancelled",
        timestamp: ISO,
      },
    ],
    [
      "deny_response",
      { kind: "deny_response", requestId: "r-1", toolName: "t", timestamp: TIME },
      { kind: "deny_response", requestId: "r-1", toolName: "t", timestamp: ISO },
    ],
  ])("%s: payload is the whole event with an ISO timestamp", (_kind, event, payload) => {
    const prepared = prepareEvent(event);
    expect(prepared.payload).toEqual(payload);
    expect(prepared.canonical).toBe(canonicalize(payload));
    expect(prepared.columns).toEqual({
      requestId: event.requestId,
      eventType: event.kind,
      toolName: event.toolName,
      occurredAt: TIME,
    });
  });

  it("keeps optional authorize fields out of the payload when absent", () => {
    const minimal: AuditEvent = {
      kind: "authorize",
      requestId: "r-1",
      toolName: "t",
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: "a",
      timestamp: TIME,
    };
    expect(Object.keys(prepareEvent(minimal).payload).sort()).toEqual([
      "agentId",
      "decision",
      "kind",
      "reasons",
      "requestId",
      "timestamp",
      "toolName",
    ]);
  });

  it("is not affected by later mutation of the caller's Date", () => {
    const time = new Date(TIME.getTime());
    const prepared = prepareEvent({ ...AUTHORIZE, timestamp: time });
    time.setTime(0);
    expect(prepared.columns.occurredAt).toEqual(TIME);
    expect(prepared.payload["timestamp"]).toBe(ISO);
  });

  it.each([
    ["an undeclared key", { ...AUTHORIZE, extra: 1 }],
    ["an unknown kind", { ...AUTHORIZE, kind: "login" }],
    ["an unknown deny code", { ...AUTHORIZE, code: "because" }],
    [
      "an unknown upstream code",
      { kind: "upstream_error", requestId: "r", toolName: "t", code: "oops", timestamp: TIME },
    ],
    ["an invalid Date", { ...AUTHORIZE, timestamp: new Date(Number.NaN) }],
    ["a timestamp before 1970", { ...AUTHORIZE, timestamp: new Date(-1) }],
    ["an ISO string instead of a Date", { ...AUTHORIZE, timestamp: ISO }],
    ["a malformed digest", { ...AUTHORIZE, argumentsDigest: "B".repeat(64) }],
    ["a malformed tool name", { ...AUTHORIZE, toolName: "../etc/passwd" }],
    ["an empty request id", { ...AUTHORIZE, requestId: "" }],
    ["a function value", { ...AUTHORIZE, agentId: () => "x" }],
    ["no object", "authorize"],
  ])("rejects %s as invalid_event", (_case, event) => {
    expect(() => prepareEvent(event)).toThrow(new AuditError("invalid_event"));
  });

  it("rejects U+0000 in a value as non_canonicalizable_payload", () => {
    expect(() =>
      prepareEvent({ ...AUTHORIZE, agentId: `credit${String.fromCodePoint(0)}bot` }),
    ).toThrow(new AuditError("non_canonicalizable_payload"));
  });

  it("error messages carry the code only", () => {
    try {
      prepareEvent({ ...AUTHORIZE, agentId: `secret-agent${String.fromCodePoint(0)}` });
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(AuditError);
      expect(String(error)).toBe("AuditError: non_canonicalizable_payload");
    }
  });
});

describe("operator kind groups", () => {
  it("leaves no operator kind outside the four groups the schema writes out", () => {
    // `tsc` fails before this runs if a kind is ungrouped; the value is the type's witness.
    expect(EVENT_CODES_COMPLETE).toBe(true);
  });
});
