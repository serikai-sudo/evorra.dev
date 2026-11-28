import { describe, expect, it } from "vitest";

import { harness, openGate, serve } from "./admission-test-support";
import { createPolicyEnforcedMcpServer, RESPONSE_TEXT, ServerFactoryError } from "./factory";
import type { PolicyEnforcedServerConfig } from "./types";

/**
 * Domain 15, hole 2: one admission bound shared by `tools/list` and `tools/call` let a flood of
 * cheap list requests fill the queue and push legitimate calls into the fixed check-failed
 * answer. The bounds are separate now, and the flat fields keep their old shared meaning.
 */

const CHECK_FAILED = {
  content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
  isError: true,
};
const DOSSIER = { content: [{ type: "text", text: "dossier c-001" }] };

function refusalOf(extra: Partial<PolicyEnforcedServerConfig>): unknown {
  const base = harness();
  try {
    createPolicyEnforcedMcpServer({ ...base.config, ...extra });
  } catch (error: unknown) {
    return error;
  }
  return undefined;
}

describe("split limiters: tools/list cannot crowd out tools/call", () => {
  it("serves every call under a list flood that a shared bound would have turned away", async () => {
    // Both methods wait in the resolver, so admission slots stay occupied while the flood lands.
    const split = openGate();
    const splitBase = harness({ holdResolve: split.promise });
    const splitServer = await serve(splitBase, {
      limiters: {
        toolsCall: { maxInFlight: 10, maxQueue: 10 },
        toolsList: { maxInFlight: 1, maxQueue: 1 },
      },
    });
    const splitLists = Array.from({ length: 100 }, () => splitServer.client.listToolNames());
    const splitCalls = Array.from({ length: 10 }, () =>
      splitServer.client.callTool("credit-dossier-read", { clientId: "c-001" }),
    );
    split.open();
    const splitResults = await Promise.all(splitCalls);
    await Promise.all(splitLists);

    expect(splitResults).toEqual(Array.from({ length: 10 }, () => DOSSIER));
    expect(splitBase.upstreamCalls).toHaveLength(10);

    // The same load against one shared bound of the same total size: the flood takes the slots
    // and most calls never reach the PDP. This is the hole the split closes.
    const shared = openGate();
    const sharedBase = harness({ holdResolve: shared.promise });
    const sharedServer = await serve(sharedBase, { maxInFlight: 11, maxQueue: 11 });
    const sharedLists = Array.from({ length: 100 }, () => sharedServer.client.listToolNames());
    const sharedCalls = Array.from({ length: 10 }, () =>
      sharedServer.client.callTool("credit-dossier-read", { clientId: "c-001" }),
    );
    shared.open();
    const sharedResults = await Promise.all(sharedCalls);
    await Promise.all(sharedLists);

    expect(sharedResults.filter((result) => result !== DOSSIER).length).toBeGreaterThan(0);
    expect(sharedBase.upstreamCalls.length).toBeLessThan(10);
  });

  it("applies the split defaults: 64 in flight and 256 queued for tools/list", async () => {
    const gate = openGate();
    const base = harness({ holdResolve: gate.promise });
    const { client } = await serve(base);

    const answers = Array.from({ length: 321 }, () => client.listToolNames());
    gate.open();
    const lists = await Promise.all(answers);

    // 64 + 256 were admitted and see the visible tool; the one beyond the queue is turned away.
    const empty = lists.filter((names) => names.length === 0);
    expect(empty).toHaveLength(1);
    expect(lists.filter((names) => names.length > 0)).toHaveLength(320);
  });

  it("keeps the flat bound meaning one bound shared by both methods", async () => {
    const gate = openGate();
    const base = harness({ hold: gate.promise });
    const { client } = await serve(base, { maxInFlight: 1, maxQueue: 0 });

    // The only in-flight slot is held by the call, so the list is turned away: the two methods
    // share one limiter exactly as they did before the bounds became configurable.
    const call = client.callTool("credit-dossier-read", { clientId: "c-001" });
    expect(await client.listToolNames()).toEqual([]);
    gate.open();
    expect(await call).toEqual(DOSSIER);
  });

  it("refuses a config that gives both the flat bound and the per-method bounds", () => {
    for (const flat of [{ maxInFlight: 4 }, { maxQueue: 4 }, { maxInFlight: 4, maxQueue: 4 }]) {
      expect(refusalOf({ ...flat, limiters: { toolsCall: { maxInFlight: 2 } } })).toEqual(
        new ServerFactoryError("limiters"),
      );
    }
    // Neither shape alone is a conflict.
    expect(refusalOf({ maxInFlight: 4, maxQueue: 4 })).toBeUndefined();
    expect(refusalOf({ limiters: { toolsCall: { maxInFlight: 2 } } })).toBeUndefined();
    expect(refusalOf({ limiters: {} })).toBeUndefined();
  });

  it.each([
    [{ toolsCall: { maxInFlight: 0 } }],
    [{ toolsCall: { maxQueue: -1 } }],
    [{ toolsList: { maxInFlight: 100_001 } }],
    [{ toolsList: { maxQueue: 1_000_001 } }],
    [{ toolsCall: { maxInFlight: 1.5 } }],
    [{ toolsCall: { unknown: 1 } }],
    [{ toolsOther: { maxInFlight: 1 } }],
    ["not an object"],
    [[]],
    [{ toolsCall: null }],
  ])("refuses a malformed limiters config (%#)", (limiters) => {
    expect(refusalOf({ limiters: limiters as never })).toEqual(new ServerFactoryError("limiters"));
  });

  it("overflows each method independently", async () => {
    const gate = openGate();
    const base = harness({ hold: gate.promise });
    const { client } = await serve(base, {
      limiters: {
        toolsCall: { maxInFlight: 1, maxQueue: 0 },
        toolsList: { maxInFlight: 1, maxQueue: 0 },
      },
    });

    const first = client.callTool("credit-dossier-read", { clientId: "c-001" });
    // The call bound is full, so a second call overflows; the list bound is untouched.
    expect(await client.callTool("credit-dossier-read", { clientId: "c-001" })).toEqual(
      CHECK_FAILED,
    );
    expect(await client.listToolNames()).toEqual(["credit-dossier-read"]);

    gate.open();
    expect(await first).toEqual(DOSSIER);
    // Only the admitted call reached the upstream; the overflowed one was never admitted.
    expect(base.upstreamCalls).toEqual(["credit-dossier-read"]);
    expect(base.events.filter((event) => event.kind === "authorize")).toHaveLength(1);
  });
});
