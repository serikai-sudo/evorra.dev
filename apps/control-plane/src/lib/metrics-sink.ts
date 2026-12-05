import { METRIC, type MetricsSink } from "@mcpshield/server-factory";

/**
 * The reader the server factory's counters never had (domain 15). The factory counts admission,
 * rejection, in-flight work and upstream outcomes into a `MetricsSink`; until this file there was
 * no sink in any live process, so overload was fail-closed but invisible.
 *
 * Two rules shape it. The sink is on the hot path, so it never throws and never allocates beyond
 * one map entry per label set: a broken reader must not become a broken server (the factory does
 * drop a throwing sink, but it should not have to). And nothing but a fixed code reaches a label
 * value: the factory promises that already, and this file refuses anything else rather than
 * trusting it, because the snapshot is served over HTTP and a label is the one place a tool name
 * or an agent id could surface.
 */

/** The only label values the factory emits. Not exported as arrays by it, so written out here. */
const METHODS = ["tools/call", "tools/list"] as const;
const REASONS = ["queue_overflow", "quota_exceeded"] as const;
const OUTCOMES = [
  "ok",
  "principal_resolve_failed",
  "pdp_failed",
  "upstream_failed",
  "upstream_timeout",
  "upstream_reported_error",
  "upstream_invalid_result",
  "request_cancelled",
  "resource_exhausted",
  "internal_error",
] as const;

export const METRIC_LABEL_VALUES = Object.freeze({
  methods: METHODS,
  reasons: REASONS,
  outcomes: OUTCOMES,
} as const);

/** A value the closed lists do not contain. It can only appear if the factory's own codes drift. */
export const INVALID_LABEL = "[invalid]";

export type MetricKind = "counter" | "gauge";

type MetricShape = {
  readonly name: string;
  readonly kind: MetricKind;
  readonly help: string;
  /** Label name -> the values it may take. A label outside this map is dropped. */
  readonly labels: Readonly<Record<string, readonly string[]>>;
};

/**
 * The declared surface, in the order it is served. `inflight_current` is the only gauge: it moves
 * by +1 and -1 around work in progress, so it is a level, not a total.
 */
const SHAPES: readonly MetricShape[] = Object.freeze([
  Object.freeze({
    name: METRIC.admitted,
    kind: "counter" as const,
    help: "Requests the admission bound let through, by method.",
    labels: Object.freeze({ method: METHODS }),
  }),
  Object.freeze({
    name: METRIC.rejected,
    kind: "counter" as const,
    help: "Requests turned away before the policy decision, by method and reason.",
    labels: Object.freeze({ method: METHODS, reason: REASONS }),
  }),
  Object.freeze({
    name: METRIC.upstreamOutcome,
    kind: "counter" as const,
    help: "How a tool call ended: ok, or the fixed code of its failure.",
    labels: Object.freeze({ result: OUTCOMES }),
  }),
  Object.freeze({
    name: METRIC.inflight,
    kind: "gauge" as const,
    help: "Requests admitted and not yet settled, by method.",
    labels: Object.freeze({ method: METHODS }),
  }),
]);

const SHAPE_OF: ReadonlyMap<string, MetricShape> = new Map(
  SHAPES.map((shape) => [shape.name, shape] as const),
);

export type MetricSample = {
  readonly labels: Readonly<Record<string, string>>;
  readonly value: number;
};

export type MetricFamily = {
  readonly name: string;
  readonly kind: MetricKind;
  readonly help: string;
  /** Sorted by the canonical label key, so one state has one serialisation. */
  readonly samples: readonly MetricSample[];
};

export type MetricsSnapshot = readonly MetricFamily[];

export type InMemoryMetrics = {
  readonly sink: MetricsSink;
  /** A frozen copy; later counting does not change what a caller already holds. */
  readonly snapshot: () => MetricsSnapshot;
};

/** `k=v` pairs, label names sorted by code units: the identity of a label set. */
function keyOf(labels: Readonly<Record<string, string>>): string {
  return Object.keys(labels)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
    .map((name) => `${name}=${labels[name] ?? ""}`)
    .join(",");
}

/**
 * One own data property, read defensively. The factory hands over a frozen plain object, but this
 * sink is on the hot path of every request: a label holder that is `null`, or a proxy whose trap
 * throws, must cost a label value and not a request. An own data property also means a getter
 * never runs here.
 */
function labelValue(labels: unknown, name: string): unknown {
  if (typeof labels !== "object" || labels === null) {
    return undefined;
  }
  try {
    return Object.getOwnPropertyDescriptor(labels, name)?.value;
  } catch {
    return undefined;
  }
}

/**
 * The label set this metric accepts, with every value checked against its closed list. A label
 * the shape does not declare is dropped; a value the list does not contain becomes
 * `[invalid]` — never the caller's own string.
 */
function cleanLabels(
  shape: MetricShape,
  labels: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  const cleaned: Record<string, string> = {};
  for (const [name, allowed] of Object.entries(shape.labels)) {
    const value: unknown = labelValue(labels, name);
    cleaned[name] = typeof value === "string" && allowed.includes(value) ? value : INVALID_LABEL;
  }
  return cleaned;
}

export function createInMemoryMetricsSink(): InMemoryMetrics {
  type Sample = { labels: Record<string, string>; value: number };
  /** Metric name -> label key -> the sample. Only declared names ever become keys. */
  const families = new Map<string, Map<string, Sample>>();

  const counter = (name: string, labels: Readonly<Record<string, string>>, delta: number): void => {
    const shape = SHAPE_OF.get(name);
    // A metric this file does not declare is not served, so counting it would be dead memory.
    if (shape === undefined || !Number.isSafeInteger(delta)) {
      return;
    }
    const cleaned = cleanLabels(shape, labels);
    const key = keyOf(cleaned);
    let family = families.get(name);
    if (family === undefined) {
      family = new Map<string, Sample>();
      families.set(name, family);
    }
    const existing = family.get(key);
    if (existing === undefined) {
      family.set(key, { labels: { ...cleaned }, value: delta });
      return;
    }
    // Integer arithmetic throughout: a gauge moves by -1, a counter only ever by +1.
    existing.value += delta;
  };

  const snapshot = (): MetricsSnapshot =>
    Object.freeze(
      SHAPES.map((shape) => {
        const family = families.get(shape.name) ?? new Map<string, Sample>();
        const samples = [...family]
          .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
          .map(([, sample]) =>
            Object.freeze({ labels: Object.freeze({ ...sample.labels }), value: sample.value }),
          );
        return Object.freeze({
          name: shape.name,
          kind: shape.kind,
          help: shape.help,
          samples: Object.freeze(samples),
        });
      }),
    );

  return Object.freeze({ sink: Object.freeze({ counter }), snapshot });
}

/** Prometheus escaping of a label value: backslash, quote and newline, in that order. */
function escapeLabelValue(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n");
}

/**
 * Prometheus text exposition, written out rather than taken from a library: the format is four
 * lines of rules and a dependency here would be a dependency in an air-gapped image. A family
 * with no samples still prints its `HELP` and `TYPE`, so a reader can tell "nothing happened yet"
 * from "this build does not have that metric".
 */
export function renderPrometheus(snapshot: MetricsSnapshot): string {
  const lines: string[] = [];
  for (const family of snapshot) {
    lines.push(`# HELP ${family.name} ${family.help}`);
    lines.push(`# TYPE ${family.name} ${family.kind}`);
    for (const sample of family.samples) {
      const labels = Object.keys(sample.labels)
        .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
        .map((name) => `${name}="${escapeLabelValue(sample.labels[name] ?? "")}"`)
        .join(",");
      lines.push(
        labels === ""
          ? `${family.name} ${String(sample.value)}`
          : `${family.name}{${labels}} ${String(sample.value)}`,
      );
    }
  }
  return `${lines.join("\n")}\n`;
}
