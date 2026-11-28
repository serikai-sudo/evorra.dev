import { describe, expect, it } from "vitest";

import { harness, serve, sumOf } from "./admission-test-support";
import { createPolicyEnforcedMcpServer, RESPONSE_TEXT, ServerFactoryError } from "./factory";
import { METRIC } from "./metrics";
import type { AuditEvent, QuotaConfig } from "./types";

/**
 * Domain 15, hole 5: one agent could spend the whole admission bound and crowd the others out.
 * The quota is charged to the resolved `agent.id` after the resolver and before the PDP, and a
 * request that gets no token is an audited deny with the resolver's own fixed answer.
 */

const CHECK_FAILED = {
  content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
  isError: true,
};
const DOSSIER = { content: [{ type: "text", text: "dossier c-001" }] };
const ARGS = { clientId: "c-001" };

/** A quota that grants exactly `capacity` requests and refills far beyond any test. */
const burst = (capacity: number): QuotaConfig => ({
  capacity,
  refillPerSecond: 0.001,
});

function upstreamErrorCodes(events: readonly AuditEvent[]): readonly string[] {
  return events.filter((event) => event.kind === "upstream_error").map((event) => event.code);
}

describe("per-principal quota", () => {
  it("changes nothing when no quota is configured", async () => {
    const base = harness();
    const { client } = await serve(base);
    for (let i = 0; i < 5; i += 1) {
      expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    }
    expect(base.upstreamCalls).toHaveLength(5);
    expect(upstreamErrorCodes(base.events)).toEqual([]);
  });

  it("serves the burst and then denies with the resolver's fixed answer, audited", async () => {
    const base = harness({ metrics: "record" });
    const { client } = await serve(base, { quota: burst(2) });

    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(CHECK_FAILED);

    expect(base.upstreamCalls).toHaveLength(2);
    expect(upstreamErrorCodes(base.events)).toEqual(["resource_exhausted"]);
    // The refusal is recorded and then denied, exactly as a resolver failure is.
    const kinds = base.events.map((event) => event.kind);
    expect(kinds.slice(-2)).toEqual(["upstream_error", "deny_response"]);
    expect(
      base.counted.filter(
        (entry) => entry.name === METRIC.rejected && entry.labels["reason"] === "quota_exceeded",
      ),
    ).toEqual([
      {
        name: METRIC.rejected,
        labels: { method: "tools/call", reason: "quota_exceeded" },
        delta: 1,
      },
    ]);
    expect(sumOf(base.counted, METRIC.upstreamOutcome)).toBe(3);
  });

  it("refuses before the PDP and before the upstream", async () => {
    const base = harness();
    const { client } = await serve(base, { quota: burst(1) });

    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(base.pdpCalls).toEqual(["credit-dossier-read"]);

    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(CHECK_FAILED);
    // No second decision was asked for and no second execution happened.
    expect(base.pdpCalls).toEqual(["credit-dossier-read"]);
    expect(base.upstreamCalls).toEqual(["credit-dossier-read"]);
    // There is no `authorize` record for the throttled request: it never reached the PDP.
    expect(base.events.filter((event) => event.kind === "authorize")).toHaveLength(1);
  });

  it("keeps one bucket per agent: a drained agent does not throttle another", async () => {
    let current = "agent-a";
    const base = harness({ agentId: () => current });
    const { client } = await serve(base, { quota: burst(1) });

    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(CHECK_FAILED);

    current = "agent-b";
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(CHECK_FAILED);

    current = "agent-a";
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(CHECK_FAILED);
    expect(base.upstreamCalls).toHaveLength(2);
  });

  it("never refuses a principal the factory accepted, up to the longest agent id", async () => {
    // The resolver schema accepts an id of 4096 characters, so the quota key limit is the same:
    // a legitimate long id must not be denied service by its own quota.
    const base = harness({ agentId: "a".repeat(4_096) });
    const { client } = await serve(base, { quota: burst(2) });
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(DOSSIER);
    expect(upstreamErrorCodes(base.events)).toEqual([]);
  });

  it("keeps the agent id out of the audit trail and out of the counters", async () => {
    const secret = "secret-token-xyz";
    const base = harness({ agentId: secret, metrics: "record" });
    const { client } = await serve(base, { quota: burst(1) });
    await client.callTool("credit-dossier-read", ARGS);
    await client.callTool("credit-dossier-read", ARGS);

    const rejection = base.events.filter((event) => event.kind === "upstream_error");
    expect(JSON.stringify(rejection)).not.toContain(secret);
    expect(JSON.stringify(base.counted)).not.toContain(secret);
    // The `authorize` record names the agent by contract; the throttling record does not.
    expect(rejection.map((event) => Object.keys(event).sort())).toEqual([
      ["code", "kind", "requestId", "timestamp", "toolName"],
    ]);
  });

  it.each([
    [{ capacity: 0, refillPerSecond: 1 }],
    [{ capacity: 1 }],
    [{ refillPerSecond: 1 }],
    [{ capacity: 1, refillPerSecond: 0 }],
    [{ capacity: 1, refillPerSecond: 1, maxKeys: 0 }],
    [{ capacity: 1, refillPerSecond: 1, unknown: 1 }],
    ["not an object"],
    [null],
  ])("refuses a malformed quota config without naming its field (%#)", (quota) => {
    const base = harness();
    let thrown: unknown;
    try {
      createPolicyEnforcedMcpServer({ ...base.config, quota: quota as never });
    } catch (error: unknown) {
      thrown = error;
    }
    expect(thrown).toEqual(new ServerFactoryError("quota"));
    expect((thrown as ServerFactoryError).message).toBe("invalid_config: quota");
  });
});
