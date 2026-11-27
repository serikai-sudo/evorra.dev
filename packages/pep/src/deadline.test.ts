import { afterEach, describe, expect, it, vi } from "vitest";

import { DEADLINE_LIMITS, type TimerPort, withDeadline } from "./deadline";

/** A deterministic timer port: time moves only when a test advances it. */
class FakeTimer implements TimerPort {
  public now = 0;
  private nextId = 1;
  private readonly tasks = new Map<
    number,
    { readonly at: number; readonly callback: () => void }
  >();

  public readonly setTimeout = (callback: () => void, ms: number): unknown => {
    const id = this.nextId;
    this.nextId += 1;
    this.tasks.set(id, { at: this.now + ms, callback });
    return id;
  };

  public readonly clearTimeout = (handle: unknown): void => {
    if (typeof handle === "number") {
      this.tasks.delete(handle);
    }
  };

  public get pending(): number {
    return this.tasks.size;
  }

  public advance(ms: number): void {
    this.now += ms;
    for (const [id, task] of [...this.tasks.entries()].sort((a, b) => a[1].at - b[1].at)) {
      if (task.at <= this.now) {
        this.tasks.delete(id);
        task.callback();
      }
    }
  }
}

type Deferred<T> = {
  readonly promise: Promise<T>;
  readonly resolve: (value: T) => void;
  readonly reject: (error: unknown) => void;
};

function deferred<T>(): Deferred<T> {
  let resolve: (value: T) => void = () => undefined;
  let reject: (error: unknown) => void = () => undefined;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Lets queued microtasks run without touching timers. */
const flush = async (): Promise<void> => {
  for (let i = 0; i < 4; i += 1) {
    await Promise.resolve();
  }
};

let unhandled = 0;
const onUnhandled = (): void => {
  unhandled += 1;
};
process.on("unhandledRejection", onUnhandled);

afterEach(() => {
  vi.useRealTimers();
  expect(unhandled).toBe(0);
});

describe("withDeadline: a port call bounded in time, outcomes as values", () => {
  it("passes a value that arrives in time through and disarms the timer", async () => {
    const timer = new FakeTimer();
    const answer = deferred<string>();
    let seen: AbortSignal | undefined;
    const pending = withDeadline(
      (signal) => {
        seen = signal;
        return answer.promise;
      },
      { timeoutMs: 100, timer },
    );
    expect(timer.pending).toBe(1);
    timer.advance(99);
    answer.resolve("principal");
    expect(await pending).toEqual({ ok: true, value: "principal" });
    expect(timer.pending).toBe(0);
    // The signal handed to the port is aborted after settlement: a late worker stops too.
    expect(seen?.aborted).toBe(true);
    expect(await withDeadline(() => 42, { timeoutMs: 1, timer })).toEqual({ ok: true, value: 42 });
  });

  it("ends a hanging call at the deadline, not before, with the fixed timeout outcome", async () => {
    const timer = new FakeTimer();
    let seen: AbortSignal | undefined;
    let settled = false;
    const pending = withDeadline(
      (signal) => {
        seen = signal;
        return new Promise<never>(() => undefined);
      },
      { timeoutMs: 250, timer },
    ).then((outcome) => {
      settled = true;
      return outcome;
    });
    timer.advance(249);
    await flush();
    expect(settled).toBe(false);
    expect(seen?.aborted).toBe(false);
    timer.advance(1);
    expect(await pending).toEqual({ ok: false, reason: "timeout" });
    expect(seen?.aborted).toBe(true);
    expect(timer.pending).toBe(0);
  });

  it("honours an external signal: already aborted skips the call, aborted later ends the wait", async () => {
    const timer = new FakeTimer();
    const aborted = new AbortController();
    aborted.abort();
    let called = 0;
    expect(
      await withDeadline(
        () => {
          called += 1;
          return "never";
        },
        { timeoutMs: 100, signal: aborted.signal, timer },
      ),
    ).toEqual({ ok: false, reason: "aborted" });
    expect(called).toBe(0);
    expect(timer.pending).toBe(0);

    const controller = new AbortController();
    let seen: AbortSignal | undefined;
    const pending = withDeadline(
      (signal) => {
        seen = signal;
        return new Promise<never>(() => undefined);
      },
      { timeoutMs: 100, signal: controller.signal, timer },
    );
    timer.advance(10);
    controller.abort();
    expect(await pending).toEqual({ ok: false, reason: "aborted" });
    expect(seen?.aborted).toBe(true);
    expect(timer.pending).toBe(0);
  });

  it("turns a rejection or a synchronous throw into `rejected`, without the error text", async () => {
    const timer = new FakeTimer();
    const rejected = await withDeadline(() => Promise.reject(new Error("secret-detail")), {
      timeoutMs: 100,
      timer,
    });
    expect(rejected).toEqual({ ok: false, reason: "rejected" });
    expect(JSON.stringify(rejected)).not.toContain("secret-detail");
    expect(
      await withDeadline(
        () => {
          throw new Error("secret-detail");
        },
        { timeoutMs: 100, timer },
      ),
    ).toEqual({ ok: false, reason: "rejected" });
    expect(timer.pending).toBe(0);
  });

  it("ignores a settlement that comes after the deadline and never leaks an unhandled rejection", async () => {
    const timer = new FakeTimer();
    const late = deferred<string>();
    const first = withDeadline(() => late.promise, { timeoutMs: 50, timer });
    timer.advance(50);
    expect(await first).toEqual({ ok: false, reason: "timeout" });
    late.reject(new Error("too late"));
    await flush();
    expect(await first).toEqual({ ok: false, reason: "timeout" });

    const lateValue = deferred<string>();
    const second = withDeadline(() => lateValue.promise, { timeoutMs: 50, timer });
    timer.advance(50);
    lateValue.resolve("ignored");
    await flush();
    expect(await second).toEqual({ ok: false, reason: "timeout" });
    expect(unhandled).toBe(0);
  });

  it("refuses malformed options without calling the port", async () => {
    const timer = new FakeTimer();
    let called = 0;
    const fn = (): string => {
      called += 1;
      return "x";
    };
    const bad: unknown[] = [
      undefined,
      null,
      {},
      { timeoutMs: 0, timer },
      { timeoutMs: DEADLINE_LIMITS.maxTimeoutMs + 1, timer },
      { timeoutMs: 1.5, timer },
      { timeoutMs: "100", timer },
      { timeoutMs: 100, timer, extra: true },
      { timeoutMs: 100, timer, signal: {} },
      { timeoutMs: 100, timer: { setTimeout: () => 1 } },
      { timeoutMs: 100, timer: null },
    ];
    for (const options of bad) {
      expect(
        await withDeadline(fn, options as Parameters<typeof withDeadline>[1]),
        JSON.stringify(options),
      ).toEqual({ ok: false, reason: "invalid_options" });
    }
    expect(called).toBe(0);
    expect(timer.pending).toBe(0);
    // A timer that cannot arm the deadline is refused too: the call would otherwise be unbounded.
    const broken: TimerPort = {
      setTimeout: () => {
        throw new Error("no timers");
      },
      clearTimeout: () => undefined,
    };
    expect(await withDeadline(fn, { timeoutMs: 100, timer: broken })).toEqual({
      ok: false,
      reason: "invalid_options",
    });
    expect(called).toBe(0);
    // A timer that fires synchronously settles the outcome before `fn` could run: `fn` does not.
    const eager: TimerPort = {
      setTimeout: (callback) => {
        callback();
        return 1;
      },
      clearTimeout: () => undefined,
    };
    expect(await withDeadline(fn, { timeoutMs: 100, timer: eager })).toEqual({
      ok: false,
      reason: "timeout",
    });
    expect(called).toBe(0);
    // A signal whose listener registration throws is refused the same way, timer disarmed.
    const hostile = new AbortController().signal;
    Object.defineProperty(hostile, "addEventListener", {
      value: () => {
        throw new Error("no listeners");
      },
    });
    expect(await withDeadline(fn, { timeoutMs: 100, timer, signal: hostile })).toEqual({
      ok: false,
      reason: "invalid_options",
    });
    expect(called).toBe(0);
    expect(timer.pending).toBe(0);
  });

  it("keeps concurrent deadlines independent and works on the global timers by default", async () => {
    const timer = new FakeTimer();
    const short = withDeadline(() => new Promise<never>(() => undefined), {
      timeoutMs: 100,
      timer,
    });
    const long = withDeadline(() => new Promise<never>(() => undefined), { timeoutMs: 200, timer });
    const quick = withDeadline(() => "done", { timeoutMs: 100, timer });
    // A value settles on the microtask queue; only then may the clock move on.
    expect(await quick).toEqual({ ok: true, value: "done" });
    timer.advance(100);
    expect(await short).toEqual({ ok: false, reason: "timeout" });
    let longSettled = false;
    void long.then(() => {
      longSettled = true;
    });
    await flush();
    expect(longSettled).toBe(false);
    timer.advance(100);
    expect(await long).toEqual({ ok: false, reason: "timeout" });

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const viaGlobals = withDeadline(() => new Promise<never>(() => undefined), {
      timeoutMs: 1_000,
    });
    await vi.advanceTimersByTimeAsync(999);
    let globalsSettled = false;
    void viaGlobals.then(() => {
      globalsSettled = true;
    });
    await flush();
    expect(globalsSettled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await viaGlobals).toEqual({ ok: false, reason: "timeout" });
  });
});
