import type { UpstreamErrorCode } from "./types";

/**
 * The server's counters. The sink is the operator's: this file only decides what is counted and
 * guarantees that counting never changes a decision. A sink that fails is dropped for the life of
 * the server after one stderr line, so a broken exporter costs observability and nothing else.
 * "Fails" includes answering with a rejected promise: `counter` is declared to return nothing, but
 * an exporter that pushes over a network is naturally written `async`, and an unobserved rejection
 * is an `unhandledRejection`, which ends the process. Every answer is therefore drained.
 */

export const METRIC = Object.freeze({
  /** Requests the admission bound let through, by method. */
  admitted: "requests_admitted_total",
  /** Requests turned away before the upstream, by method and reason. */
  rejected: "requests_rejected_total",
  /** How a `tools/call` ended: `ok` or the fixed code of its failure. */
  upstreamOutcome: "upstream_outcome_total",
  /** Admitted and not yet settled, by method; moved by +1 and -1. */
  inflight: "inflight_current",
} as const);

/** The methods the server serves; the only values a `method` label ever takes. */
export type MetricMethod = "tools/call" | "tools/list";

/**
 * Why a request never reached the PDP. `queue_overflow` is the admission bound; the quota is
 * the per-principal token bucket. Both answer the caller with the same fixed text, so the
 * counters are the only place the two are told apart.
 */
export type RejectionReason = "queue_overflow" | "quota_exceeded";

/** `ok`, or the same fixed code the audit trail records. */
export type UpstreamOutcome = "ok" | UpstreamErrorCode;

export type MetricsRecorder = {
  readonly admitted: (method: MetricMethod) => void;
  readonly rejected: (method: MetricMethod, reason: RejectionReason) => void;
  readonly upstream: (outcome: UpstreamOutcome) => void;
  readonly enter: (method: MetricMethod) => void;
  readonly leave: (method: MetricMethod) => void;
};

const NO_OP: MetricsRecorder = Object.freeze({
  admitted: (): void => undefined,
  rejected: (): void => undefined,
  upstream: (): void => undefined,
  enter: (): void => undefined,
  leave: (): void => undefined,
});

/** One line, without the sink's error: the exporter is the operator's, its failure is not news. */
function writeMetricsFallback(): void {
  try {
    process.stderr.write(`${JSON.stringify({ metrics_fallback: true })}\n`);
  } catch {
    // Nothing is left to fall back to; the request is unaffected either way.
  }
}

/** An answer that is a promise is drained here, so a rejection never reaches the process. */
function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (typeof value === "object" && value !== null) || typeof value === "function"
    ? typeof (value as { then?: unknown }).then === "function"
    : false;
}

/**
 * Wraps the operator's sink. `undefined` for no sink gives the no-op recorder, so the hot path is
 * free of conditionals and byte-identical to a deployment without metrics; `undefined` for a
 * value that is not a sink is how the caller learns to refuse the config. The method is read
 * **once**, here: a getter that answers differently on a second read must not be able to pass the
 * check and then fail the call.
 */
export function createMetricsRecorder(sink: unknown): MetricsRecorder | undefined {
  if (sink === undefined) {
    return NO_OP;
  }
  if (typeof sink !== "object" || sink === null) {
    return undefined;
  }
  const method: unknown = Reflect.get(sink, "counter");
  if (typeof method !== "function") {
    return undefined;
  }
  const counter = method.bind(sink) as (
    name: string,
    labels: Readonly<Record<string, string>>,
    delta: number,
  ) => unknown;
  let alive = true;
  /** Idempotent: several answers can already be in flight when the first of them rejects. */
  const die = (): void => {
    if (!alive) {
      return;
    }
    alive = false;
    writeMetricsFallback();
  };
  const count = (name: string, labels: Readonly<Record<string, string>>, delta: number): void => {
    if (!alive) {
      return;
    }
    try {
      const answer: unknown = counter(name, Object.freeze({ ...labels }), delta);
      if (isThenable(answer)) {
        // The sink is asynchronous. Its rejection is observed here and nowhere else, so it costs
        // the sink its life instead of the process. The rejection arrives on a later microtask,
        // so a few more counts can be handed to a sink that is already failing; they are lost
        // with the rest, and the sink is called no more once the first rejection is seen.
        answer.then(undefined, die);
      }
    } catch {
      die();
    }
  };
  return Object.freeze({
    admitted: (method: MetricMethod): void => {
      count(METRIC.admitted, { method }, 1);
    },
    rejected: (method: MetricMethod, reason: RejectionReason): void => {
      count(METRIC.rejected, { method, reason }, 1);
    },
    upstream: (outcome: UpstreamOutcome): void => {
      count(METRIC.upstreamOutcome, { result: outcome }, 1);
    },
    enter: (method: MetricMethod): void => {
      count(METRIC.inflight, { method }, 1);
    },
    leave: (method: MetricMethod): void => {
      count(METRIC.inflight, { method }, -1);
    },
  });
}
