import { afterEach, describe, expect, it } from "vitest";

import { CONCURRENCY_LIMITS, createConcurrencyLimiter } from "./concurrency";
import { PepError } from "./types";

type Gate = { readonly promise: Promise<void>; readonly open: () => void };

function gate(): Gate {
  let open: () => void = () => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

const flush = async (): Promise<void> => {
  for (let i = 0; i < 6; i += 1) {
    await Promise.resolve();
  }
};

let unhandled = 0;
const onUnhandled = (): void => {
  unhandled += 1;
};
process.on("unhandledRejection", onUnhandled);

afterEach(() => {
  expect(unhandled).toBe(0);
});

/** A task that records when it starts and finishes only when its gate opens. */
function task(started: string[], id: string, hold: Gate): () => Promise<string> {
  return async () => {
    started.push(id);
    await hold.promise;
    return id;
  };
}

describe("createConcurrencyLimiter: bounded in-flight calls, FIFO queue, immediate overflow", () => {
  it("runs calls in parallel up to maxInFlight", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 3, maxQueue: 10 });
    const started: string[] = [];
    const hold = gate();
    const runs = ["a", "b", "c"].map((id) => limiter.run(task(started, id, hold)));
    await flush();
    expect(started).toEqual(["a", "b", "c"]);
    expect(limiter.inFlight).toBe(3);
    expect(limiter.queued).toBe(0);
    hold.open();
    expect(await Promise.all(runs)).toEqual([
      { ok: true, value: "a" },
      { ok: true, value: "b" },
      { ok: true, value: "c" },
    ]);
    expect(limiter.inFlight).toBe(0);
  });

  it("queues calls beyond maxInFlight and serves them in arrival order", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 1, maxQueue: 3 });
    const started: string[] = [];
    const holds = { a: gate(), b: gate(), c: gate(), d: gate() };
    const runs = (["a", "b", "c", "d"] as const).map((id) =>
      limiter.run(task(started, id, holds[id])),
    );
    await flush();
    expect(started).toEqual(["a"]);
    expect(limiter.inFlight).toBe(1);
    expect(limiter.queued).toBe(3);
    holds.a.open();
    await flush();
    expect(started).toEqual(["a", "b"]);
    expect(limiter.queued).toBe(2);
    holds.b.open();
    await flush();
    holds.c.open();
    await flush();
    expect(started).toEqual(["a", "b", "c", "d"]);
    holds.d.open();
    expect((await Promise.all(runs)).map((outcome) => (outcome.ok ? outcome.value : "no"))).toEqual(
      ["a", "b", "c", "d"],
    );
    expect(limiter.inFlight).toBe(0);
    expect(limiter.queued).toBe(0);
  });

  it("turns a call beyond the queue away at once, without waiting for a slot", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 1, maxQueue: 1 });
    const started: string[] = [];
    const hold = gate();
    const first = limiter.run(task(started, "a", hold));
    const second = limiter.run(task(started, "b", hold));
    // Nothing has been released: an awaited overflow proves it resolved on its own.
    expect(await limiter.run(task(started, "c", hold))).toEqual({
      ok: false,
      reason: "queue_overflow",
    });
    expect(started).toEqual(["a"]);
    expect(limiter.queued).toBe(1);

    const noQueue = createConcurrencyLimiter({ maxInFlight: 1, maxQueue: 0 });
    const busy = noQueue.run(task(started, "x", hold));
    expect(await noQueue.run(task(started, "y", hold))).toEqual({
      ok: false,
      reason: "queue_overflow",
    });
    hold.open();
    expect(await Promise.all([first, second, busy])).toEqual([
      { ok: true, value: "a" },
      { ok: true, value: "b" },
      { ok: true, value: "x" },
    ]);
  });

  it("maps a rejected or throwing call to `rejected` and frees its slot for the next one", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 1, maxQueue: 2 });
    const started: string[] = [];
    const hold = gate();
    const failing = limiter.run(() => Promise.reject(new Error("secret-detail")));
    const throwing = limiter.run(() => {
      throw new Error("secret-detail");
    });
    const next = limiter.run(task(started, "n", hold));
    const outcome = await failing;
    expect(outcome).toEqual({ ok: false, reason: "rejected" });
    expect(JSON.stringify(outcome)).not.toContain("secret-detail");
    expect(await throwing).toEqual({ ok: false, reason: "rejected" });
    await flush();
    expect(started).toEqual(["n"]);
    hold.open();
    expect(await next).toEqual({ ok: true, value: "n" });
    expect(limiter.inFlight).toBe(0);
  });

  it("settles every admitted call and returns to idle; synchronous values are fine", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 2, maxQueue: 8 });
    const started: string[] = [];
    const holds = Array.from({ length: 10 }, () => gate());
    const runs = holds.map((hold, index) => limiter.run(task(started, String(index), hold)));
    await flush();
    expect(limiter.inFlight).toBe(2);
    expect(limiter.queued).toBe(8);
    for (const hold of holds) {
      hold.open();
      await flush();
    }
    const outcomes = await Promise.all(runs);
    expect(outcomes.every((outcome) => outcome.ok)).toBe(true);
    expect(started).toEqual(holds.map((_, index) => String(index)));
    expect(limiter.inFlight).toBe(0);
    expect(limiter.queued).toBe(0);
    expect(await limiter.run(() => "sync")).toEqual({ ok: true, value: "sync" });
    expect(Object.isFrozen(limiter)).toBe(true);
  });

  it("drains a deep queue of synchronously throwing calls without recursing through the stack", async () => {
    const limiter = createConcurrencyLimiter({ maxInFlight: 1, maxQueue: 20_000 });
    const runs = Array.from({ length: 20_000 }, () =>
      limiter.run(() => {
        throw new Error("sync");
      }),
    );
    const outcomes = await Promise.all(runs);
    expect(outcomes.every((outcome) => !outcome.ok && outcome.reason === "rejected")).toBe(true);
    expect(limiter.inFlight).toBe(0);
    expect(limiter.queued).toBe(0);
    expect(await limiter.run(() => "after")).toEqual({ ok: true, value: "after" });
  });

  it("refuses a malformed config synchronously, naming only the field", () => {
    const cases: [unknown, string][] = [
      [{ maxInFlight: 0, maxQueue: 1 }, "maxInFlight"],
      [{ maxInFlight: CONCURRENCY_LIMITS.maxInFlight + 1, maxQueue: 1 }, "maxInFlight"],
      [{ maxInFlight: 1.5, maxQueue: 1 }, "maxInFlight"],
      [{ maxInFlight: 1, maxQueue: -1 }, "maxQueue"],
      [{ maxInFlight: 1, maxQueue: CONCURRENCY_LIMITS.maxQueue + 1 }, "maxQueue"],
      [{ maxInFlight: 1 }, "maxQueue"],
      [{ maxInFlight: 1, maxQueue: 1, extra: true }, "extra"],
      [undefined, "config"],
      [null, "config"],
      ["limits", "config"],
      [
        new Proxy(
          {},
          {
            ownKeys: () => {
              throw new Error("trap");
            },
          },
        ),
        "config",
      ],
    ];
    for (const [config, field] of cases) {
      let thrown: unknown;
      try {
        createConcurrencyLimiter(config as Parameters<typeof createConcurrencyLimiter>[0]);
      } catch (error: unknown) {
        thrown = error;
      }
      expect(thrown, field).toBeInstanceOf(PepError);
      if (thrown instanceof PepError) {
        expect(thrown.code).toBe("invalid_config");
        expect(thrown.message).toBe(`invalid_config: ${field}`);
      }
    }
  });
});
