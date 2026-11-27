import { z } from "zod";

/**
 * `withDeadline`: an asynchronous port call bounded in time. The outcome is a value, never an
 * exception: a caller on the enforcement hot path reads `ok` and fails closed on anything else.
 * Time is injectable (`TimerPort`), and the default port reads the global timers at call time,
 * so fake timers in tests take effect. No Cedar, no policy-engine: this file is a pure primitive.
 */

export type TimerPort = {
  readonly setTimeout: (callback: () => void, ms: number) => unknown;
  readonly clearTimeout: (handle: unknown) => void;
};

export type DeadlineOptions = {
  /** Integer milliseconds, 1..3_600_000. Required: a primitive does not guess a deadline. */
  readonly timeoutMs: number;
  /** An external abort (e.g. the caller's own cancellation) ends the wait with `aborted`. */
  readonly signal?: AbortSignal;
  /** Defaults to the global timers, read when the call is made. */
  readonly timer?: TimerPort;
};

export type DeadlineFailure = "timeout" | "aborted" | "rejected" | "invalid_options";

export type DeadlineOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: DeadlineFailure };

export const DEADLINE_LIMITS = Object.freeze({
  minTimeoutMs: 1,
  maxTimeoutMs: 3_600_000,
} as const);

const timeoutSchema = z.int().min(DEADLINE_LIMITS.minTimeoutMs).max(DEADLINE_LIMITS.maxTimeoutMs);

const OPTION_KEYS: ReadonlySet<string> = new Set(["timeoutMs", "signal", "timer"]);

function hasMethod(port: unknown, method: string): boolean {
  if (typeof port !== "object" || port === null) {
    return false;
  }
  const candidate: unknown = Reflect.get(port, method);
  return typeof candidate === "function";
}

function isTimerPort(value: unknown): value is TimerPort {
  return hasMethod(value, "setTimeout") && hasMethod(value, "clearTimeout");
}

/** The global timers, looked up per call so that a test's fake timers are honoured. */
function globalTimer(): TimerPort {
  return {
    setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
    clearTimeout: (handle) => {
      globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>);
    },
  };
}

type ParsedOptions = {
  readonly timeoutMs: number;
  readonly signal: AbortSignal | undefined;
  readonly timer: TimerPort;
};

/**
 * Functions and `AbortSignal` are not plain data, so the options are checked by hand: zod for the
 * number, `instanceof` and method presence for the rest, unknown keys refused. Never throws.
 */
function parseOptions(options: unknown): ParsedOptions | undefined {
  try {
    if (typeof options !== "object" || options === null) {
      return undefined;
    }
    if (!Object.keys(options).every((key) => OPTION_KEYS.has(key))) {
      return undefined;
    }
    const timeoutMs = timeoutSchema.safeParse(Reflect.get(options, "timeoutMs"));
    if (!timeoutMs.success) {
      return undefined;
    }
    const signal: unknown = Reflect.get(options, "signal");
    if (signal !== undefined && !(signal instanceof AbortSignal)) {
      return undefined;
    }
    const timer: unknown = Reflect.get(options, "timer");
    if (timer !== undefined && !isTimerPort(timer)) {
      return undefined;
    }
    return { timeoutMs: timeoutMs.data, signal, timer: timer ?? globalTimer() };
  } catch {
    return undefined;
  }
}

/**
 * Runs `fn` with a signal that is aborted when the deadline passes or `options.signal` aborts.
 * Resolves with the first of: `fn`'s value (`ok`), the deadline (`timeout`), the external abort
 * (`aborted`), `fn` throwing or rejecting (`rejected`). A late settlement of `fn` is ignored and
 * never surfaces as an unhandled rejection. Never throws; never hangs.
 */
export function withDeadline<T>(
  fn: (signal: AbortSignal) => Promise<T> | T,
  options: DeadlineOptions,
): Promise<DeadlineOutcome<T>> {
  const parsed = parseOptions(options);
  if (parsed === undefined) {
    return Promise.resolve({ ok: false, reason: "invalid_options" });
  }
  const { timeoutMs, signal: external, timer } = parsed;
  if (external?.aborted === true) {
    return Promise.resolve({ ok: false, reason: "aborted" });
  }
  return new Promise<DeadlineOutcome<T>>((resolve) => {
    const controller = new AbortController();
    let settled = false;
    let handle: unknown;
    let onAbort: (() => void) | undefined;

    const finish = (outcome: DeadlineOutcome<T>): void => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        timer.clearTimeout(handle);
      } catch {
        // A timer port that cannot clear leaves a stale callback; `settled` makes it inert.
      }
      if (external !== undefined && onAbort !== undefined) {
        try {
          external.removeEventListener("abort", onAbort);
        } catch {
          // A hostile signal object cannot keep the outcome from being delivered.
        }
      }
      controller.abort();
      resolve(outcome);
    };

    try {
      handle = timer.setTimeout(() => {
        finish({ ok: false, reason: "timeout" });
      }, timeoutMs);
    } catch {
      // Without an armed deadline the call could hang: fail closed instead of calling `fn`.
      finish({ ok: false, reason: "invalid_options" });
      return;
    }
    if (external !== undefined) {
      onAbort = () => {
        finish({ ok: false, reason: "aborted" });
      };
      try {
        external.addEventListener("abort", onAbort, { once: true });
      } catch {
        // The external abort could not be observed: fail closed instead of calling `fn`.
        finish({ ok: false, reason: "invalid_options" });
        return;
      }
    }
    // A timer port that fired synchronously has already settled the outcome: `fn` must not run.
    // (Read through a call: the flag is written inside `finish`, which the narrowing cannot see.)
    const isSettled = (): boolean => settled;
    if (isSettled()) {
      return;
    }

    let pending: Promise<T>;
    try {
      pending = Promise.resolve(fn(controller.signal));
    } catch {
      finish({ ok: false, reason: "rejected" });
      return;
    }
    pending.then(
      (value) => {
        finish({ ok: true, value });
      },
      () => {
        finish({ ok: false, reason: "rejected" });
      },
    );
  });
}
