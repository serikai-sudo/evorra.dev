import { z } from "zod";

import { PepError } from "./types";

/**
 * `createConcurrencyLimiter`: at most `maxInFlight` calls run at once, at most `maxQueue` wait
 * in FIFO order, and everything beyond is turned away at once with a fixed outcome. No timers,
 * no clocks: the order of arrival alone decides the order of service, so the limiter is
 * deterministic and keeps working under fake timers. `run` never rejects and never hangs a
 * caller that it did not admit. No Cedar, no policy-engine: this file is a pure primitive.
 */

export type ConcurrencyLimiterConfig = {
  /** Integer, 1..100_000. */
  readonly maxInFlight: number;
  /** Integer, 0..1_000_000. Zero means no queue: beyond `maxInFlight` is an overflow. */
  readonly maxQueue: number;
};

export type LimitFailure = "queue_overflow" | "rejected";

export type LimitOutcome<T> =
  { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: LimitFailure };

export type ConcurrencyLimiter = {
  /** Runs `fn` now or after its turn; `queue_overflow` when the queue is full. Never rejects. */
  readonly run: <T>(fn: () => Promise<T> | T) => Promise<LimitOutcome<T>>;
  /** Calls admitted and not yet settled. */
  readonly inFlight: number;
  /** Calls waiting for a slot. */
  readonly queued: number;
};

export const CONCURRENCY_LIMITS = Object.freeze({
  minInFlight: 1,
  maxInFlight: 100_000,
  minQueue: 0,
  maxQueue: 1_000_000,
} as const);

const configSchema = z.strictObject({
  maxInFlight: z.int().min(CONCURRENCY_LIMITS.minInFlight).max(CONCURRENCY_LIMITS.maxInFlight),
  maxQueue: z.int().min(CONCURRENCY_LIMITS.minQueue).max(CONCURRENCY_LIMITS.maxQueue),
});

const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** Only the schema's own field names are reported; an unknown key is named if it looks like one. */
function fieldOf(issue: z.core.$ZodIssue): string {
  if (issue.code === "unrecognized_keys") {
    const key = issue.keys[0];
    return key !== undefined && FIELD_NAME.test(key) ? key : "config";
  }
  const head = issue.path[0];
  return typeof head === "string" && FIELD_NAME.test(head) ? head : "config";
}

function parseConfig(config: unknown): z.output<typeof configSchema> {
  let parsed: ReturnType<typeof configSchema.safeParse>;
  try {
    parsed = configSchema.safeParse(config);
  } catch {
    throw new PepError("invalid_config", "config");
  }
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new PepError("invalid_config", issue === undefined ? "config" : fieldOf(issue));
  }
  return parsed.data;
}

/** How far the head index may run ahead before the consumed prefix of the queue is dropped. */
const COMPACT_AFTER = 4_096;

/** Throws `PepError("invalid_config", <field>)` synchronously on a malformed config. */
export function createConcurrencyLimiter(config: ConcurrencyLimiterConfig): ConcurrencyLimiter {
  const { maxInFlight, maxQueue } = parseConfig(config);
  let inFlight = 0;
  // FIFO as an array with a moving head: O(1) dequeue, bounded compaction, no timers.
  let queue: (() => void)[] = [];
  let head = 0;

  const queued = (): number => queue.length - head;

  /** Frees the slot of a settled call and hands it to the oldest waiting call, if there is one. */
  const release = (): void => {
    inFlight -= 1;
    if (head >= queue.length) {
      queue = [];
      head = 0;
      return;
    }
    const next = queue[head];
    head += 1;
    if (head >= COMPACT_AFTER && head * 2 >= queue.length) {
      queue = queue.slice(head);
      head = 0;
    }
    // The slot changes hands now, so a new arrival cannot overtake the queue; the call itself
    // starts on the microtask queue, so a chain of synchronously throwing calls never recurses
    // through `release` (a deep queue would otherwise exhaust the stack).
    inFlight += 1;
    if (next !== undefined) {
      queueMicrotask(next);
    }
  };

  const run = <T>(fn: () => Promise<T> | T): Promise<LimitOutcome<T>> => {
    const execute = async (): Promise<LimitOutcome<T>> => {
      try {
        const value = await fn();
        return { ok: true, value };
      } catch {
        return { ok: false, reason: "rejected" };
      } finally {
        release();
      }
    };
    if (inFlight < maxInFlight) {
      inFlight += 1;
      return execute();
    }
    if (queued() >= maxQueue) {
      return Promise.resolve({ ok: false, reason: "queue_overflow" });
    }
    return new Promise<LimitOutcome<T>>((resolve) => {
      queue.push(() => {
        resolve(execute());
      });
    });
  };

  return Object.freeze({
    run,
    get inFlight(): number {
      return inFlight;
    },
    get queued(): number {
      return queued();
    },
  });
}
