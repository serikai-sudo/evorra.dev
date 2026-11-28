import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import { harness, serve } from "./admission-test-support";
import { RESPONSE_TEXT } from "./factory";
import type { AuditEvent } from "./types";

/**
 * Step 15 added four optional config fields. A deployment that passes none of them must behave
 * exactly as it did before: the same answers, the same audit events in the same order, and no
 * counter anywhere. The baseline below is written out as a literal rather than derived from the
 * code under test, so a change in that behaviour has to be made here deliberately.
 */

const ARGS = { clientId: "c-001" };
const DOSSIER = { content: [{ type: "text", text: "dossier c-001" }] };
/** The documented rule, computed here rather than read back from the server. */
const DIGEST = createHash("sha256").update('{"clientId":"c-001"}').digest("hex");

/** Drops the two fields that are new on every request by design. */
function shapeOf(event: AuditEvent): Record<string, unknown> {
  const { requestId, timestamp, ...rest } = event;
  expect(typeof requestId).toBe("string");
  expect(timestamp).toBeInstanceOf(Date);
  return rest;
}

describe("back-compat: no new field given, nothing observable changes", () => {
  it("answers twenty calls and audits them exactly as before step 15", async () => {
    const base = harness();
    const { client } = await serve(base);

    const answers = [];
    for (let i = 0; i < 20; i += 1) {
      answers.push(await client.callTool("credit-dossier-read", ARGS));
    }

    expect(answers).toEqual(Array.from({ length: 20 }, () => DOSSIER));
    expect(base.upstreamCalls).toEqual(Array.from({ length: 20 }, () => "credit-dossier-read"));
    // Two events per request, in this order, with these fields and no others.
    expect(base.events.map(shapeOf)).toEqual(
      Array.from({ length: 20 }, () => [
        {
          kind: "authorize",
          toolName: "credit-dossier-read",
          decision: "allow",
          reasons: ["permit-0001"],
          agentId: "credit-bot",
          onBehalfOf: "aigerim",
          argumentsDigest: DIGEST,
        },
        { kind: "upstream_ok", toolName: "credit-dossier-read" },
      ]).flat(),
    );
    // Every request got its own id, and no counter was produced without a sink.
    const ids = new Set(base.events.map((event) => event.requestId));
    expect(ids.size).toBe(20);
    expect(base.counted).toEqual([]);
  });

  it("keeps the three fixed answers and their bytes", () => {
    expect(RESPONSE_TEXT).toEqual({
      denied: "Access denied by security policy",
      checkFailed: "Access check failed",
      executionFailed: "Tool execution failed",
    });
    expect(Object.isFrozen(RESPONSE_TEXT)).toBe(true);
  });

  it("answers an unknown tool and a resolver failure exactly as before", async () => {
    const unknown = harness();
    const unknownServer = await serve(unknown);
    expect(await unknownServer.client.callTool("no-such-tool", ARGS)).toEqual({
      content: [{ type: "text", text: RESPONSE_TEXT.denied }],
      isError: true,
    });
    expect(unknown.events.map(shapeOf)).toEqual([
      {
        kind: "authorize",
        toolName: "no-such-tool",
        decision: "deny",
        reasons: [],
        code: "unknown_tool",
        agentId: "credit-bot",
        onBehalfOf: "aigerim",
      },
      { kind: "deny_response", toolName: "no-such-tool" },
    ]);

    const failing = harness({ resolveFails: true });
    const failingServer = await serve(failing);
    expect(await failingServer.client.callTool("credit-dossier-read", ARGS)).toEqual({
      content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
      isError: true,
    });
    expect(failing.events.map(shapeOf)).toEqual([
      { kind: "upstream_error", toolName: "credit-dossier-read", code: "principal_resolve_failed" },
      { kind: "deny_response", toolName: "credit-dossier-read" },
    ]);
  });

  it("answers a quota refusal byte for byte like a resolver failure", async () => {
    // The only new user-visible path. It must be indistinguishable from the pre-step-15 answer
    // a caller already got when identification failed.
    const throttled = harness();
    const throttledServer = await serve(throttled, {
      quota: { capacity: 1, refillPerSecond: 0.001 },
    });
    await throttledServer.client.callTool("credit-dossier-read", ARGS);
    const refused = await throttledServer.client.callTool("credit-dossier-read", ARGS);

    const failing = harness({ resolveFails: true });
    const failingServer = await serve(failing);
    const unidentified = await failingServer.client.callTool("credit-dossier-read", ARGS);

    expect(JSON.stringify(refused)).toBe(JSON.stringify(unidentified));
  });
});
