import { describe, expect, it } from "vitest";

import { harness, serve } from "./admission-test-support";
import { createPolicyEnforcedMcpServer, ServerFactoryError } from "./factory";
import type { PolicyEnforcedServerConfig } from "./types";

/**
 * Domain 15, hole 4: the port deadlines add up. `deny()` records `deny_response` on every path,
 * so one request can write three audit events, and the worst case is
 * `resolverTimeoutMs + sinkTimeoutMs * 3 + upstreamTimeoutMs` — about 150 s on the defaults,
 * with the admission slot held the whole time. A declared budget turns that into a config error
 * at construction instead of a request that takes minutes.
 */

const DEFAULT_BUDGET = 30_000 + 30_000 * 3 + 30_000;

function refusalOf(extra: Partial<PolicyEnforcedServerConfig>): unknown {
  const base = harness();
  try {
    createPolicyEnforcedMcpServer({ ...base.config, ...extra });
  } catch (error: unknown) {
    return error;
  }
  return undefined;
}

describe("request budget", () => {
  it("accepts a config whose port deadlines fit, to the millisecond", () => {
    expect(
      refusalOf({
        resolverTimeoutMs: 1_000,
        sinkTimeoutMs: 1_000,
        upstreamTimeoutMs: 1_000,
        maxRequestBudgetMs: 5_000,
      }),
    ).toBeUndefined();
    // 1000 + 3000 + 1000 = 5000: equal fits, one millisecond less does not.
    expect(
      refusalOf({
        resolverTimeoutMs: 1_000,
        sinkTimeoutMs: 1_000,
        upstreamTimeoutMs: 1_000,
        maxRequestBudgetMs: 4_999,
      }),
    ).toEqual(new ServerFactoryError("request_budget"));
  });

  it("refuses the default deadlines under a budget smaller than their sum", () => {
    expect(refusalOf({ maxRequestBudgetMs: DEFAULT_BUDGET })).toBeUndefined();
    expect(refusalOf({ maxRequestBudgetMs: DEFAULT_BUDGET - 1 })).toEqual(
      new ServerFactoryError("request_budget"),
    );
    // The documented default worst case.
    expect(DEFAULT_BUDGET).toBe(150_000);
  });

  it("counts three sink writes, because deny_response is always recorded", () => {
    // A budget that would fit a single sink write but not three.
    expect(
      refusalOf({
        resolverTimeoutMs: 100,
        sinkTimeoutMs: 10_000,
        upstreamTimeoutMs: 1_000,
        maxRequestBudgetMs: 20_000,
      }),
    ).toEqual(new ServerFactoryError("request_budget"));
    expect(
      refusalOf({
        resolverTimeoutMs: 100,
        sinkTimeoutMs: 10_000,
        upstreamTimeoutMs: 1_000,
        maxRequestBudgetMs: 31_100,
      }),
    ).toBeUndefined();
  });

  it("checks nothing when the budget is not declared", async () => {
    // The defaults sum to 150 s and are accepted, exactly as before this was configurable.
    const base = harness();
    const { client } = await serve(base);
    expect(await client.callTool("credit-dossier-read", { clientId: "c-001" })).toEqual({
      content: [{ type: "text", text: "dossier c-001" }],
    });
  });

  it.each([[99], [600_001], [1_000.5], ["5000"], [Number.NaN], [null]])(
    "refuses a malformed budget value (%#)",
    (budget) => {
      expect(refusalOf({ maxRequestBudgetMs: budget as never })).toEqual(
        new ServerFactoryError("maxRequestBudgetMs"),
      );
    },
  );

  it("names the budget, not a port, when the ports themselves are valid", () => {
    const error = refusalOf({ maxRequestBudgetMs: 100 });
    expect(error).toBeInstanceOf(ServerFactoryError);
    expect((error as ServerFactoryError).message).toBe("invalid_config: request_budget");
    expect((error as ServerFactoryError).field).toBe("request_budget");
  });
});
