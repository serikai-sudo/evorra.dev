import { afterEach, describe, expect, it, vi } from "vitest";

import { createTokenBucketQuota, QUOTA_LIMITS, type TokenBucketQuota } from "./token-bucket";
import { PepError } from "./types";

/**
 * The quota is a pure function of the clock and the key, so every test drives an injected clock
 * and asserts exact outcomes. One test uses vitest's fake timers to prove the default clock is
 * read per call.
 */

type Clock = { readonly now: () => number; readonly advance: (ms: number) => void };

function clock(start = 1_000): Clock {
  let instant = start;
  return {
    now: (): number => instant,
    advance: (ms: number): void => {
      instant += ms;
    },
  };
}

function quotaOf(
  capacity: number,
  refillPerSecond: number,
  time: Clock,
  maxKeys?: number,
): TokenBucketQuota {
  return createTokenBucketQuota({
    capacity,
    refillPerSecond,
    now: time.now,
    ...(maxKeys === undefined ? {} : { maxKeys }),
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("createTokenBucketQuota: refill", () => {
  it("spends the burst, denies beyond it and grants again once a token is refilled", () => {
    const time = clock();
    const quota = quotaOf(2, 1, time);

    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 1 });
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });

    time.advance(999);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
    time.advance(1);
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
  });

  it("works at the slowest refill, 0.001 tokens per second, and keeps the fraction", () => {
    const time = clock();
    const quota = quotaOf(1, QUOTA_LIMITS.minRefillPerSecond, time);

    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
    time.advance(999_000);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });

    // The denied call accounted for 0.999 tokens; the fraction is kept, so the last second of
    // the thousand is enough. A refill floored per call would never grant this key again.
    time.advance(1_000);
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
  });

  it("accrues across many sub-token intervals instead of losing the remainder", () => {
    const time = clock();
    const quota = quotaOf(1, 1, time);
    expect(quota.acquire("a").ok).toBe(true);

    // Ten denied probes of 100 ms each accrue exactly one token.
    for (let i = 0; i < 10; i += 1) {
      time.advance(100);
      if (i < 9) {
        expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
      }
    }
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
  });

  it("never refills past the capacity and a clock that goes backwards adds nothing", () => {
    const time = clock();
    const quota = quotaOf(3, 1_000, time);
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 2 });

    time.advance(600_000);
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 2 });
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 1 });
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });

    time.advance(-600_000);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
  });

  it("reads the default clock on every call, so fake timers take effect", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
    const quota = createTokenBucketQuota({ capacity: 1, refillPerSecond: 1 });

    expect(quota.acquire("a").ok).toBe(true);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
    vi.setSystemTime(new Date("2026-01-01T00:00:01.000Z"));
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
  });

  it("grants nothing when the clock is unusable, and never throws", () => {
    const broken = createTokenBucketQuota({
      capacity: 10,
      refillPerSecond: 1,
      now: (): number => Number.NaN,
    });
    expect(broken.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });

    const throwing = createTokenBucketQuota({
      capacity: 10,
      refillPerSecond: 1,
      now: (): number => {
        throw new Error("no clock");
      },
    });
    expect(throwing.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
  });
});

describe("createTokenBucketQuota: keys", () => {
  it("holds one bucket per key: a drained key does not touch another", () => {
    const time = clock();
    const quota = quotaOf(1, 1, time);

    expect(quota.acquire("agent-a")).toEqual({ ok: true, remaining: 0 });
    expect(quota.acquire("agent-a")).toEqual({ ok: false, reason: "quota_exceeded" });
    expect(quota.acquire("agent-b")).toEqual({ ok: true, remaining: 0 });
    expect(quota.size()).toBe(2);
  });

  it.each([
    ["empty", ""],
    ["too long", "x".repeat(QUOTA_LIMITS.maxKeyLength + 1)],
    ["NUL", "a\u0000b"],
    ["bidi override", "a‮b"],
    ["zero width", "a​b"],
    ["newline", "a\nb"],
  ])("refuses a key that is %s", (_label, key) => {
    const quota = quotaOf(10, 1, clock());
    expect(quota.acquire(key)).toEqual({ ok: false, reason: "invalid_key" });
    expect(quota.size()).toBe(0);
  });

  it("refuses a key that is not a string and accepts one of exactly the maximum length", () => {
    const quota = quotaOf(10, 1, clock());
    const notStrings: readonly unknown[] = [undefined, null, 1, true, {}, [], Symbol("s")];
    for (const value of notStrings) {
      expect(quota.acquire(value as string)).toEqual({ ok: false, reason: "invalid_key" });
    }
    expect(quota.acquire("x".repeat(QUOTA_LIMITS.maxKeyLength)).ok).toBe(true);
  });

  it("refuses a new key rather than hand a debtor its tokens back at maxKeys", () => {
    const time = clock();
    const quota = quotaOf(1, 1, time, 2);

    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
    expect(quota.acquire("b")).toEqual({ ok: true, remaining: 0 });
    expect(quota.size()).toBe(2);

    // Both held keys still owe a token, so there is nothing that can be dropped without
    // refunding somebody. The new key is refused: fail closed, no silent bypass of the quota.
    expect(quota.acquire("c")).toEqual({ ok: false, reason: "quota_exceeded" });
    expect(quota.size()).toBe(2);
    // The debts are intact.
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
    expect(quota.acquire("b")).toEqual({ ok: false, reason: "quota_exceeded" });

    // Once time has repaid a debt, that bucket is evictable: dropping a full bucket is the same
    // as refilling it, so the new key is admitted.
    time.advance(1_000);
    expect(quota.acquire("c")).toEqual({ ok: true, remaining: 0 });
    expect(quota.size()).toBe(2);
  });

  it("closes the alternating-key bypass that a small maxKeys would otherwise open", () => {
    const time = clock();
    // The worst case: one slot and two principals taking turns. Handing each of them a fresh
    // bucket would mean the quota never throttles anybody.
    const quota = quotaOf(1, 1, time, 1);
    expect(quota.acquire("a")).toEqual({ ok: true, remaining: 0 });
    const verdicts: string[] = [];
    for (let round = 0; round < 6; round += 1) {
      const outcome = quota.acquire(round % 2 === 0 ? "b" : "a");
      verdicts.push(outcome.ok ? "ok" : outcome.reason);
    }
    expect(verdicts).toEqual(Array.from({ length: 6 }, () => "quota_exceeded"));
  });

  it("prefers evicting a full bucket, because that eviction changes nothing", () => {
    const time = clock();
    const quota = quotaOf(2, 1, time, 2);

    // "a" is drained by one token, "b" by two; one second of refill brings "a" back to capacity
    // and leaves "b" one token short.
    expect(quota.acquire("a").ok).toBe(true);
    expect(quota.acquire("b").ok).toBe(true);
    expect(quota.acquire("b").ok).toBe(true);
    time.advance(1_000);

    // "a" is both the least recently used and full, so it is the one dropped.
    expect(quota.acquire("fresh")).toEqual({ ok: true, remaining: 1 });
    expect(quota.size()).toBe(2);
    // "b" survived with its debt: a fresh bucket would have answered `remaining: 1`.
    expect(quota.acquire("b")).toEqual({ ok: true, remaining: 0 });
  });
});

describe("createTokenBucketQuota: lifecycle and config", () => {
  it("close drops every bucket, grants nothing afterwards and is idempotent", () => {
    const time = clock();
    const quota = quotaOf(5, 1, time);
    expect(quota.acquire("a").ok).toBe(true);
    expect(quota.size()).toBe(1);

    quota.close();
    expect(quota.size()).toBe(0);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
    quota.close();
    quota.close();
    expect(quota.size()).toBe(0);
    expect(quota.acquire("a")).toEqual({ ok: false, reason: "quota_exceeded" });
  });

  it("is deterministic: ten quotas on the same clock answer identically", () => {
    const transcripts = Array.from({ length: 10 }, () => {
      const time = clock();
      const quota = quotaOf(3, 2, time);
      const seen: string[] = [];
      for (const step of [0, 0, 0, 0, 250, 250, 1_000, 0]) {
        time.advance(step);
        const outcome = quota.acquire("agent");
        seen.push(outcome.ok ? `ok:${String(outcome.remaining)}` : outcome.reason);
      }
      return seen.join("|");
    });
    expect(new Set(transcripts).size).toBe(1);
    expect(transcripts[0]).toBe("ok:2|ok:1|ok:0|quota_exceeded|quota_exceeded|ok:0|ok:1|ok:0");
  });

  it("is frozen and refuses a malformed config synchronously, naming the field", () => {
    expect(Object.isFrozen(quotaOf(1, 1, clock()))).toBe(true);

    const cases: readonly (readonly [string, unknown])[] = [
      ["config", undefined],
      ["config", null],
      ["config", "quota"],
      ["capacity", { refillPerSecond: 1 }],
      ["capacity", { capacity: 0, refillPerSecond: 1 }],
      ["capacity", { capacity: 1_000_001, refillPerSecond: 1 }],
      ["capacity", { capacity: 1.5, refillPerSecond: 1 }],
      ["refillPerSecond", { capacity: 1 }],
      ["refillPerSecond", { capacity: 1, refillPerSecond: 0 }],
      ["refillPerSecond", { capacity: 1, refillPerSecond: 1_000_001 }],
      ["refillPerSecond", { capacity: 1, refillPerSecond: Number.NaN }],
      ["maxKeys", { capacity: 1, refillPerSecond: 1, maxKeys: 0 }],
      ["maxKeys", { capacity: 1, refillPerSecond: 1, maxKeys: 1_000_001 }],
      ["now", { capacity: 1, refillPerSecond: 1, now: 123 }],
      ["burst", { capacity: 1, refillPerSecond: 1, burst: 5 }],
      ["config", { capacity: 1, refillPerSecond: 1, "not a field": 5 }],
    ];
    for (const [field, config] of cases) {
      let thrown: unknown;
      try {
        createTokenBucketQuota(config as never);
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
