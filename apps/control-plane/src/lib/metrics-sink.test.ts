import {
  METRIC,
  type MetricMethod,
  type RejectionReason,
  type UpstreamOutcome,
} from "@mcpshield/server-factory";
import { describe, expect, it } from "vitest";

import {
  createInMemoryMetricsSink,
  INVALID_LABEL,
  METRIC_LABEL_VALUES,
  renderPrometheus,
  type MetricsSnapshot,
} from "./metrics-sink";

/** Mutual assignability: neither side has a member the other lacks. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

/**
 * The factory exports the metric names and the label *types*, but not the arrays of values, so
 * this file writes the values out. These three checks run in `tsc`: a code added to the factory's
 * unions without being added here is a type error, not a silently unlabelled counter.
 */
const methodsMatch: Same<MetricMethod, (typeof METRIC_LABEL_VALUES.methods)[number]> = true;
const reasonsMatch: Same<RejectionReason, (typeof METRIC_LABEL_VALUES.reasons)[number]> = true;
const outcomesMatch: Same<UpstreamOutcome, (typeof METRIC_LABEL_VALUES.outcomes)[number]> = true;

function lines(snapshot: MetricsSnapshot): readonly string[] {
  return renderPrometheus(snapshot).split("\n");
}

describe("in-memory metrics sink", () => {
  it("mirrors the factory's label values exactly", () => {
    expect([methodsMatch, reasonsMatch, outcomesMatch]).toEqual([true, true, true]);
  });

  it("records a counter per label set and sums repeats", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);
    sink.counter(METRIC.admitted, { method: "tools/list" }, 1);
    sink.counter(METRIC.rejected, { method: "tools/call", reason: "queue_overflow" }, 1);
    sink.counter(METRIC.upstreamOutcome, { result: "ok" }, 1);

    const taken = snapshot();
    expect(taken.map((family) => family.name)).toEqual([
      METRIC.admitted,
      METRIC.rejected,
      METRIC.upstreamOutcome,
      METRIC.inflight,
    ]);
    expect(taken[0]?.samples).toEqual([
      { labels: { method: "tools/call" }, value: 2 },
      { labels: { method: "tools/list" }, value: 1 },
    ]);
    expect(taken[1]?.samples).toEqual([
      { labels: { method: "tools/call", reason: "queue_overflow" }, value: 1 },
    ]);
    expect(taken[2]?.samples).toEqual([{ labels: { result: "ok" }, value: 1 }]);
    // Nothing was in flight, and the family is still declared.
    expect(taken[3]?.name).toBe(METRIC.inflight);
    expect(taken[3]?.kind).toBe("gauge");
    expect(typeof taken[3]?.help).toBe("string");
    expect(taken[3]?.samples).toEqual([]);
  });

  it("lets the gauge come back down", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter(METRIC.inflight, { method: "tools/call" }, 1);
    sink.counter(METRIC.inflight, { method: "tools/call" }, 1);
    sink.counter(METRIC.inflight, { method: "tools/call" }, -1);
    sink.counter(METRIC.inflight, { method: "tools/call" }, -1);
    expect(snapshot()[3]?.samples).toEqual([{ labels: { method: "tools/call" }, value: 0 }]);
    expect(renderPrometheus(snapshot())).toContain(`${METRIC.inflight}{method="tools/call"} 0`);
  });

  it("serialises one state the same way every time", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    // Recorded out of order on purpose: the serialisation is sorted, not insertion-ordered.
    sink.counter(METRIC.admitted, { method: "tools/list" }, 1);
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);
    sink.counter(METRIC.upstreamOutcome, { result: "pdp_failed" }, 1);
    sink.counter(METRIC.upstreamOutcome, { result: "ok" }, 1);

    const first = renderPrometheus(snapshot());
    for (let run = 0; run < 10; run += 1) {
      expect(renderPrometheus(snapshot())).toBe(first);
    }
    expect(first).toContain(`${METRIC.admitted}{method="tools/call"} 1\n`);
    expect(first.indexOf('method="tools/call"')).toBeLessThan(first.indexOf('method="tools/list"'));
    expect(first.indexOf('result="ok"')).toBeLessThan(first.indexOf('result="pdp_failed"'));
    expect(first.endsWith("\n")).toBe(true);
  });

  it("prints HELP and TYPE for a family with no samples", () => {
    const rendered = lines(createInMemoryMetricsSink().snapshot());
    expect(rendered).toContain(`# TYPE ${METRIC.admitted} counter`);
    expect(rendered).toContain(`# TYPE ${METRIC.inflight} gauge`);
    expect(rendered.filter((line) => line.startsWith("# HELP "))).toHaveLength(4);
    expect(rendered.filter((line) => line !== "" && !line.startsWith("#"))).toEqual([]);
  });

  it("escapes a backslash, a quote and a newline in a label value", () => {
    // Values come from closed lists, so this is reached only if the factory's codes drift; the
    // escaping is what keeps that from producing a malformed exposition.
    const snapshot: MetricsSnapshot = [
      {
        name: METRIC.admitted,
        kind: "counter",
        help: "h",
        samples: [{ labels: { method: 'a\\b"c\nd' }, value: 1 }],
      },
    ];
    expect(renderPrometheus(snapshot)).toBe(
      `# HELP ${METRIC.admitted} h\n# TYPE ${METRIC.admitted} counter\n` +
        `${METRIC.admitted}{method="a\\\\b\\"c\\nd"} 1\n`,
    );
  });

  it("replaces a label value outside the closed list, and never echoes it", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter(METRIC.admitted, { method: "tools/secret-admin-endpoint" }, 1);
    sink.counter(METRIC.upstreamOutcome, { result: "credit-dossier-read" }, 1);
    sink.counter(METRIC.rejected, { method: "tools/call", reason: "c-001" }, 1);

    const rendered = renderPrometheus(snapshot());
    expect(rendered).toContain(`${METRIC.admitted}{method="${INVALID_LABEL}"} 1`);
    expect(rendered).toContain(`${METRIC.upstreamOutcome}{result="${INVALID_LABEL}"} 1`);
    expect(rendered).toContain(
      `${METRIC.rejected}{method="tools/call",reason="${INVALID_LABEL}"} 1`,
    );
    for (const literal of ["secret-admin-endpoint", "credit-dossier-read", "c-001"]) {
      expect(rendered).not.toContain(literal);
    }
  });

  it("drops a label the metric does not declare, and an undeclared metric entirely", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter(METRIC.admitted, { method: "tools/call", agentId: "credit-bot" }, 1);
    sink.counter("evorra_made_up_total", { method: "tools/call" }, 1);

    const taken = snapshot();
    expect(taken).toHaveLength(4);
    expect(taken[0]?.samples).toEqual([{ labels: { method: "tools/call" }, value: 1 }]);
    expect(renderPrometheus(taken)).not.toContain("credit-bot");
    expect(renderPrometheus(taken)).not.toContain("evorra_made_up_total");
  });

  it("ignores a delta that is not a safe integer", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    for (const delta of [1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
      sink.counter(METRIC.admitted, { method: "tools/call" }, delta);
    }
    expect(snapshot()[0]?.samples).toEqual([]);
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);
    expect(snapshot()[0]?.samples).toEqual([{ labels: { method: "tools/call" }, value: 1 }]);
  });

  it("hands out a frozen copy that later counting does not change", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);
    const held = snapshot();
    sink.counter(METRIC.admitted, { method: "tools/call" }, 1);

    expect(held[0]?.samples[0]?.value).toBe(1);
    expect(snapshot()[0]?.samples[0]?.value).toBe(2);
    expect(Object.isFrozen(held)).toBe(true);
    expect(Object.isFrozen(held[0])).toBe(true);
    expect(Object.isFrozen(held[0]?.samples)).toBe(true);
    expect(Object.isFrozen(held[0]?.samples[0]?.labels)).toBe(true);
  });

  it("counts a burst of concurrent calls as their sum", async () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    await Promise.all(
      Array.from({ length: 50 }, async (_unused, index) => {
        await Promise.resolve();
        sink.counter(METRIC.admitted, { method: index % 2 === 0 ? "tools/call" : "tools/list" }, 1);
        sink.counter(METRIC.inflight, { method: "tools/call" }, 1);
        sink.counter(METRIC.inflight, { method: "tools/call" }, -1);
      }),
    );
    expect(snapshot()[0]?.samples).toEqual([
      { labels: { method: "tools/call" }, value: 25 },
      { labels: { method: "tools/list" }, value: 25 },
    ]);
    expect(snapshot()[3]?.samples).toEqual([{ labels: { method: "tools/call" }, value: 0 }]);
  });

  it("never throws, whatever it is handed", () => {
    const { sink, snapshot } = createInMemoryMetricsSink();
    const hostile: readonly unknown[] = [
      undefined,
      null,
      42,
      { method: { toString: (): string => "x" } },
      Object.create({ method: "tools/call" }),
      new Proxy(
        {},
        {
          get: (): never => {
            throw new Error("trap");
          },
        },
      ),
    ];
    for (const labels of hostile) {
      expect(() => {
        sink.counter(METRIC.admitted, labels as Readonly<Record<string, string>>, 1);
      }).not.toThrow();
    }
    // Every one of them is an invalid method, and none of them is a second metric.
    expect(snapshot()[0]?.samples).toEqual([
      { labels: { method: INVALID_LABEL }, value: hostile.length },
    ]);
  });
});
