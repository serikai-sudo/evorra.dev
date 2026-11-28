import { describe, expect, it, vi } from "vitest";

import { countsOf, harness, openGate, serve, sumOf } from "./admission-test-support";
import { createPolicyEnforcedMcpServer, ServerFactoryError } from "./factory";
import { createMetricsRecorder, METRIC } from "./metrics";
import type { MetricsSink } from "./types";

/**
 * Domain 15, hole 1: overload left no trace at all — a request turned away at admission had no
 * request id, no resolver, no PDP and no audit record, so a flood was invisible. The counters
 * are that trace. They are optional, they carry fixed codes only, and a sink that throws is
 * dropped after one stderr line.
 */

const ARGS = { clientId: "c-001" };

describe("metrics sink", () => {
  it("counts admission, in-flight movement and the upstream outcome of a served call", async () => {
    const base = harness({ metrics: "record" });
    const { client } = await serve(base);
    await client.callTool("credit-dossier-read", ARGS);
    await client.listToolNames();

    expect(countsOf(base.counted, METRIC.admitted)).toEqual([
      { name: METRIC.admitted, labels: { method: "tools/call" }, delta: 1 },
      { name: METRIC.admitted, labels: { method: "tools/list" }, delta: 1 },
    ]);
    expect(countsOf(base.counted, METRIC.upstreamOutcome)).toEqual([
      { name: METRIC.upstreamOutcome, labels: { result: "ok" }, delta: 1 },
    ]);
    // In flight returns to zero, and `tools/list` is counted as well as `tools/call`.
    expect(sumOf(base.counted, METRIC.inflight)).toBe(0);
    expect(countsOf(base.counted, METRIC.inflight)).toHaveLength(4);
    expect(countsOf(base.counted, METRIC.rejected)).toEqual([]);
  });

  it("counts a request the admission bound turned away, by method and reason", async () => {
    const gate = openGate();
    const base = harness({ hold: gate.promise, metrics: "record" });
    const { client } = await serve(base, {
      limiters: {
        toolsCall: { maxInFlight: 1, maxQueue: 0 },
        toolsList: { maxInFlight: 1, maxQueue: 0 },
      },
    });

    const held = client.callTool("credit-dossier-read", ARGS);
    await client.callTool("credit-dossier-read", ARGS);
    gate.open();
    await held;

    expect(countsOf(base.counted, METRIC.rejected)).toEqual([
      {
        name: METRIC.rejected,
        labels: { method: "tools/call", reason: "queue_overflow" },
        delta: 1,
      },
    ]);
    // The turned-away request was never admitted, so it is counted nowhere else.
    expect(countsOf(base.counted, METRIC.admitted)).toHaveLength(1);
  });

  it("names the failure of a call that did not reach the upstream", async () => {
    const base = harness({ resolveFails: true, metrics: "record" });
    const { client } = await serve(base);
    await client.callTool("credit-dossier-read", ARGS);

    expect(countsOf(base.counted, METRIC.upstreamOutcome)).toEqual([
      {
        name: METRIC.upstreamOutcome,
        labels: { result: "principal_resolve_failed" },
        delta: 1,
      },
    ]);
  });

  it("works without a sink and refuses one that is not a sink", async () => {
    const base = harness();
    const { client } = await serve(base);
    expect(await client.callTool("credit-dossier-read", ARGS)).toEqual({
      content: [{ type: "text", text: "dossier c-001" }],
    });
    expect(base.counted).toEqual([]);

    for (const metrics of [null, 42, "sink", {}, { counter: 1 }, []]) {
      expect(() =>
        createPolicyEnforcedMcpServer({ ...base.config, metrics: metrics as never }),
      ).toThrow(new ServerFactoryError("metrics"));
      expect(createMetricsRecorder(metrics)).toBeUndefined();
    }
    // A getter that answers with a method once and with nothing afterwards cannot pass the check
    // and then fail the call: the method is read exactly once.
    let reads = 0;
    const shifting = {
      get counter(): unknown {
        reads += 1;
        return reads === 1 ? (): void => undefined : undefined;
      },
    };
    const recorder = createMetricsRecorder(shifting);
    expect(recorder).not.toBeUndefined();
    expect(() => recorder?.admitted("tools/call")).not.toThrow();
    expect(reads).toBe(1);
  });

  it("drops a sink that throws after one stderr line, without its error text", async () => {
    const written: string[] = [];
    const stderr = vi
      .spyOn(process.stderr, "write")
      .mockImplementation((chunk: string | Uint8Array): boolean => {
        written.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
        return true;
      });
    try {
      const base = harness({ metrics: "throws" });
      const { client } = await serve(base);
      for (let i = 0; i < 3; i += 1) {
        expect(await client.callTool("credit-dossier-read", ARGS)).toEqual({
          content: [{ type: "text", text: "dossier c-001" }],
        });
      }
      const lines = written.filter((line) => line.includes("metrics_fallback"));
      expect(lines).toEqual([`${JSON.stringify({ metrics_fallback: true })}\n`]);
      expect(written.join("")).not.toContain("secret-exporter-detail");
    } finally {
      stderr.mockRestore();
    }
  });

  it("survives an asynchronous sink whose answer rejects, and drops it", async () => {
    const written: string[] = [];
    const stderr = vi
      .spyOn(process.stderr, "write")
      .mockImplementation((chunk: string | Uint8Array): boolean => {
        written.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
        return true;
      });
    let unhandled = 0;
    const onUnhandled = (): void => {
      unhandled += 1;
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      let calls = 0;
      // The natural shape of an exporter that pushes over a network. An unobserved rejection
      // here would be an `unhandledRejection`, which ends the process.
      // A `void`-typed method that in fact answers with a promise: TypeScript accepts any
      // return type here, and `async counter()` is the natural shape of a network exporter.
      const asyncSink: MetricsSink = {
        counter: (): unknown => {
          calls += 1;
          return Promise.reject(new Error("exporter down: secret-exporter-detail"));
        },
      };
      const base = harness();
      const { client } = await serve(base, { metrics: asyncSink });
      const answer = { content: [{ type: "text", text: "dossier c-001" }] };

      expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(answer);
      // A rejection is observed on a later microtask, so a few counts of the first request can
      // still be handed over; what matters is that the sink is dropped and the process lives.
      await new Promise((resolve) => setTimeout(resolve, 20));
      const afterFirst = calls;
      expect(afterFirst).toBeGreaterThan(0);
      expect(afterFirst).toBeLessThanOrEqual(4);

      for (let i = 0; i < 2; i += 1) {
        expect(await client.callTool("credit-dossier-read", ARGS)).toEqual(answer);
      }
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).toBe(0);
      // Dropped: the two later requests produced no further calls.
      expect(calls).toBe(afterFirst);
      expect(written.filter((line) => line.includes("metrics_fallback"))).toEqual([
        `${JSON.stringify({ metrics_fallback: true })}\n`,
      ]);
      expect(written.join("")).not.toContain("secret-exporter-detail");
    } finally {
      process.off("unhandledRejection", onUnhandled);
      stderr.mockRestore();
    }
  });

  it("labels carry nothing but method names and fixed codes", async () => {
    const base = harness({ agentId: "secret-token-xyz", metrics: "record" });
    const { client } = await serve(base, { quota: { capacity: 1, refillPerSecond: 0.001 } });
    await client.callTool("credit-dossier-read", { clientId: "secret-client-id" });
    await client.callTool("credit-dossier-read", { clientId: "secret-client-id" });
    await client.listToolNames();

    const labelValues = new Set(base.counted.flatMap((entry) => Object.values(entry.labels)));
    expect([...labelValues].sort()).toEqual([
      "ok",
      "quota_exceeded",
      "resource_exhausted",
      "tools/call",
      "tools/list",
    ]);
    const names = new Set(base.counted.map((entry) => entry.name));
    expect([...names].sort()).toEqual(
      [METRIC.inflight, METRIC.rejected, METRIC.admitted, METRIC.upstreamOutcome].sort(),
    );
  });

  it("counts every one of twenty concurrent calls exactly once", async () => {
    const base = harness({ metrics: "record" });
    const { client } = await serve(base);
    await Promise.all(
      Array.from({ length: 20 }, () => client.callTool("credit-dossier-read", ARGS)),
    );

    expect(sumOf(base.counted, METRIC.admitted)).toBe(20);
    expect(sumOf(base.counted, METRIC.upstreamOutcome)).toBe(20);
    expect(sumOf(base.counted, METRIC.inflight)).toBe(0);
  });

  it("freezes the labels it hands the sink and never lets a sink failure change a decision", () => {
    const seen: Readonly<Record<string, string>>[] = [];
    const sink: MetricsSink = {
      counter: (_name, labels) => {
        seen.push(labels);
      },
    };
    const recorder = createMetricsRecorder(sink);
    if (recorder === undefined) {
      throw new Error("sink refused");
    }
    recorder.admitted("tools/call");
    expect(seen).toHaveLength(1);
    expect(Object.isFrozen(seen[0])).toBe(true);

    // The no-op recorder answers every method silently.
    const noop = createMetricsRecorder(undefined);
    if (noop === undefined) {
      throw new Error("no sink should give the no-op recorder");
    }
    expect(() => {
      noop.admitted("tools/list");
      noop.rejected("tools/list", "queue_overflow");
      noop.upstream("ok");
      noop.enter("tools/call");
      noop.leave("tools/call");
    }).not.toThrow();
  });
});
