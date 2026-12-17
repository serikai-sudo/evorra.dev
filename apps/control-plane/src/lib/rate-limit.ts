/**
 * A fixed-window counter for the login forms, held in this process.
 *
 * It exists so that guessing a password or a six digit code costs an attacker something. It is
 * not a defence against a distributed attempt and does not claim to be: the password check pays a
 * full scrypt on every try, and the TOTP window is thirty seconds wide, which is what actually
 * bounds guessing. This only stops one address from spending the server's time for free.
 *
 * In memory, so it resets when the process does and is not shared between instances. A shared
 * counter needs a store every instance can reach, and that is a deployment decision rather than
 * a screen one.
 */

export type RateLimitResult = { readonly allowed: boolean; readonly retryAfterMs: number };

export type RateLimiterConfig = {
  /** Attempts allowed inside one window. */
  readonly limit: number;
  readonly windowMs: number;
  /** Distinct keys held before the oldest is dropped. */
  readonly maxKeys: number;
  readonly now?: () => number;
};

export type RateLimiter = {
  readonly take: (key: string) => RateLimitResult;
  readonly size: () => number;
};

const ALLOWED: RateLimitResult = Object.freeze({ allowed: true, retryAfterMs: 0 });

export function createRateLimiter(config: RateLimiterConfig): RateLimiter {
  const clock = config.now ?? Date.now;
  // Insertion ordered, so the first key is the oldest one seen.
  const windows = new Map<string, { count: number; startedAt: number }>();

  function take(key: string): RateLimitResult {
    const at = clock();
    if (!Number.isFinite(at)) {
      // No usable clock means no usable window, and an unbounded form is worse than a closed one.
      return { allowed: false, retryAfterMs: config.windowMs };
    }
    const current = windows.get(key);
    if (current === undefined || at - current.startedAt >= config.windowMs) {
      windows.delete(key);
      windows.set(key, { count: 1, startedAt: at });
      evict();
      return ALLOWED;
    }
    current.count += 1;
    if (current.count > config.limit) {
      return { allowed: false, retryAfterMs: current.startedAt + config.windowMs - at };
    }
    return ALLOWED;
  }

  function evict(): void {
    while (windows.size > config.maxKeys) {
      const oldest = windows.keys().next();
      if (oldest.done === true) {
        return;
      }
      windows.delete(oldest.value);
    }
  }

  return Object.freeze({ take, size: (): number => windows.size });
}

/** Ten attempts a minute per address, for each of the two login steps. */
export const LOGIN_LIMIT = Object.freeze({ limit: 10, windowMs: 60_000, maxKeys: 10_000 });

/**
 * The public application form, per network: five submissions a minute from one forwarded address.
 * Checked before the form is even read, so a flood costs this server nothing but the counter.
 */
export const APPLY_LIMIT = Object.freeze({ limit: 5, windowMs: 60_000, maxKeys: 10_000 });

/**
 * The same form, per applicant address: three submissions in ten minutes for one canonical email.
 * Checked after the form parses and before the register is written, so the 409 answer — which says
 * whether an address already has a live application — cannot be asked about one address for free.
 */
export const APPLY_ADDRESS_LIMIT = Object.freeze({ limit: 3, windowMs: 600_000, maxKeys: 10_000 });
