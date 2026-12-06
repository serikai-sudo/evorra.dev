import { describe, expect, it } from "vitest";

import { createRateLimiter, LOGIN_LIMIT } from "./rate-limit";

/** A counter that leaks, resets early or never resets is worse than none, so each is checked. */

function fixed(start: number): { now: () => number; advance: (ms: number) => void } {
  let at = start;
  return { now: () => at, advance: (ms) => (at += ms) };
}

describe("the login counter", () => {
  it("allows exactly the limit inside one window", () => {
    const clock = fixed(1_000);
    const limiter = createRateLimiter({ limit: 3, windowMs: 60_000, maxKeys: 10, now: clock.now });
    for (let attempt = 0; attempt < 3; attempt += 1) {
      expect(limiter.take("a").allowed, `attempt ${String(attempt)}`).toBe(true);
    }
    expect(limiter.take("a").allowed).toBe(false);
  });

  it("says how long is left, and opens again when the window has passed", () => {
    const clock = fixed(0);
    const limiter = createRateLimiter({ limit: 1, windowMs: 60_000, maxKeys: 10, now: clock.now });
    expect(limiter.take("a").allowed).toBe(true);
    clock.advance(20_000);
    const refused = limiter.take("a");
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterMs).toBe(40_000);

    clock.advance(40_000);
    expect(limiter.take("a").allowed).toBe(true);
  });

  it("counts each caller on its own", () => {
    const limiter = createRateLimiter({ limit: 1, windowMs: 60_000, maxKeys: 10 });
    expect(limiter.take("a").allowed).toBe(true);
    expect(limiter.take("b").allowed).toBe(true);
    expect(limiter.take("a").allowed).toBe(false);
  });

  it("drops the oldest caller rather than growing without bound", () => {
    const limiter = createRateLimiter({ limit: 1, windowMs: 60_000, maxKeys: 2 });
    limiter.take("a");
    limiter.take("b");
    limiter.take("c");
    expect(limiter.size()).toBe(2);
    // "a" was dropped, so it starts again. This is the cost of a bounded map, and it is bounded
    // by `maxKeys`: an attacker has to hold that many addresses to buy one extra attempt.
    expect(limiter.take("a").allowed).toBe(true);
  });

  it("refuses when the clock does not work", () => {
    const limiter = createRateLimiter({
      limit: 10,
      windowMs: 60_000,
      maxKeys: 10,
      now: () => Number.NaN,
    });
    expect(limiter.take("a").allowed).toBe(false);
  });

  it("uses ten attempts a minute for the login forms", () => {
    expect(LOGIN_LIMIT).toEqual({ limit: 10, windowMs: 60_000, maxKeys: 10_000 });
  });
});
