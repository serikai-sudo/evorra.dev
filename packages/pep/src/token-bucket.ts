import { z } from "zod";

import { PepError } from "./types";

/**
 * `createTokenBucketQuota`: a per-key token bucket, so one principal cannot drain the admission
 * bound and crowd the others out. A pure function of the clock and the key: no timers at all —
 * refill is computed lazily from the last accounting instant on every `acquire`, and the clock is
 * injectable, so a test's fake timers take effect. `acquire` never throws; everything it cannot
 * grant is a fixed reason. No Cedar, no policy-engine: this file is a pure primitive.
 */

export type QuotaConfig = {
  /** Burst size: tokens a fresh key starts with and the ceiling refill never passes. 1..1_000_000. */
  readonly capacity: number;
  /** Tokens added per second of elapsed time, 0.001..1_000_000. */
  readonly refillPerSecond: number;
  /** Keys held at once; beyond it the least recently used is evicted. 1..1_000_000, default 100_000. */
  readonly maxKeys?: number;
  /** Defaults to `Date.now`, read when the call is made. */
  readonly now?: () => number;
};

export type QuotaFailure = "quota_exceeded" | "invalid_key";

export type QuotaOutcome =
  /** Whole tokens left after this one was taken. */
  | { readonly ok: true; readonly remaining: number }
  | { readonly ok: false; readonly reason: QuotaFailure };

export type TokenBucketQuota = {
  /** Takes one token for `key`. Never throws; a failure is always one of `QuotaFailure`. */
  readonly acquire: (key: string) => QuotaOutcome;
  /** Drops every bucket. Afterwards nothing is granted. Idempotent. */
  readonly close: () => void;
  /** Keys currently held. */
  readonly size: () => number;
};

export const QUOTA_LIMITS = Object.freeze({
  minCapacity: 1,
  maxCapacity: 1_000_000,
  minRefillPerSecond: 0.001,
  maxRefillPerSecond: 1_000_000,
  minKeys: 1,
  maxKeys: 1_000_000,
  defaultMaxKeys: 100_000,
  /** The factory accepts an `agent.id` of this length, so the quota must not reject one. */
  maxKeyLength: 4_096,
} as const);

const numbersSchema = z.strictObject({
  capacity: z.int().min(QUOTA_LIMITS.minCapacity).max(QUOTA_LIMITS.maxCapacity),
  refillPerSecond: z
    .number()
    .min(QUOTA_LIMITS.minRefillPerSecond)
    .max(QUOTA_LIMITS.maxRefillPerSecond),
  maxKeys: z.int().min(QUOTA_LIMITS.minKeys).max(QUOTA_LIMITS.maxKeys),
});

const CONFIG_KEYS: ReadonlySet<string> = new Set(["capacity", "refillPerSecond", "maxKeys", "now"]);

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

type Settings = {
  readonly capacity: number;
  readonly refillPerSecond: number;
  readonly maxKeys: number;
  readonly now: () => number;
};

/**
 * `now` is a function and cannot pass through a plain-data schema, so the shape is checked by
 * hand and only the numbers go through zod. Throws `PepError("invalid_config", <field>)`.
 */
function parseConfig(config: unknown): Settings {
  if (typeof config !== "object" || config === null) {
    throw new PepError("invalid_config", "config");
  }
  const unknownKey = Object.keys(config).find((key) => !CONFIG_KEYS.has(key));
  if (unknownKey !== undefined) {
    throw new PepError("invalid_config", FIELD_NAME.test(unknownKey) ? unknownKey : "config");
  }
  const clock: unknown = Reflect.get(config, "now");
  if (clock !== undefined && typeof clock !== "function") {
    throw new PepError("invalid_config", "now");
  }
  const rawMaxKeys: unknown = Reflect.get(config, "maxKeys");
  let parsed: ReturnType<typeof numbersSchema.safeParse>;
  try {
    const capacity: unknown = Reflect.get(config, "capacity");
    const refillPerSecond: unknown = Reflect.get(config, "refillPerSecond");
    parsed = numbersSchema.safeParse({
      capacity,
      refillPerSecond,
      maxKeys: rawMaxKeys === undefined ? QUOTA_LIMITS.defaultMaxKeys : rawMaxKeys,
    });
  } catch {
    throw new PepError("invalid_config", "config");
  }
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new PepError("invalid_config", issue === undefined ? "config" : fieldOf(issue));
  }
  return {
    capacity: parsed.data.capacity,
    refillPerSecond: parsed.data.refillPerSecond,
    maxKeys: parsed.data.maxKeys,
    now: typeof clock === "function" ? (clock as () => number) : (): number => Date.now(),
  };
}

/** C0/C1 controls, line/paragraph separators, bidi and invisible formatting characters. */
function isSafeText(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (
      code < 0x20 ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x61c ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x2028 && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      return false;
    }
  }
  return true;
}

function isUsableKey(key: unknown): key is string {
  return (
    typeof key === "string" &&
    key.length > 0 &&
    key.length <= QUOTA_LIMITS.maxKeyLength &&
    isSafeText(key)
  );
}

/**
 * Tokens are counted in nano-tokens so that every refill is exact integer arithmetic: a float
 * accumulation loses the last bit (ten gains of 0.1 sum to 0.9999999999999999 and would deny a
 * grant that is due). The rate is quantized to nano-tokens per millisecond once, at construction.
 */
const NANO_PER_TOKEN = 1_000_000_000;

type Bucket = {
  /** Integer nano-tokens; a fractional refill is kept, never floored away. */
  nano: number;
  lastRefillAt: number;
};

/**
 * How far into the least-recently-used end eviction looks for a full bucket. Only a full bucket
 * may be evicted: a fresh key starts full, so dropping one changes nothing, while dropping a
 * bucket that still holds a debt would hand that principal its tokens back — a silent bypass of
 * the quota, and a total one at a small `maxKeys` (two alternating principals at `maxKeys: 1`
 * would never be throttled). When the scan finds none, the new key is refused instead: the table
 * is full of principals that owe tokens, which is exactly when a quota must say no. The scan is
 * bounded so eviction stays constant work.
 */
const EVICTION_SCAN = 64;

/** Throws `PepError("invalid_config", <field>)` synchronously on a malformed config. */
export function createTokenBucketQuota(config: QuotaConfig): TokenBucketQuota {
  const { capacity, refillPerSecond, maxKeys, now } = parseConfig(config);
  const capacityNano = capacity * NANO_PER_TOKEN;
  // The slowest allowed rate (0.001/s) is still 1000 nano-tokens per millisecond, so this is
  // never zero and the quantization is finer than every rate an operator can configure.
  const nanoPerMs = Math.max(1, Math.round(refillPerSecond * 1_000_000));

  /**
   * The balance a bucket holds at `instant`. Refill is lazy, so a stored balance is only as
   * recent as that key's last call; everything that reads a balance has to bring it forward,
   * including the eviction scan. A clock that went backwards adds nothing and takes nothing away,
   * and the elapsed time is clamped to what still fits under the ceiling, so the product stays a
   * safe integer however long the key was idle.
   */
  const balanceAt = (bucket: Bucket, instant: number): number => {
    const elapsedMs = Math.max(0, instant - bucket.lastRefillAt);
    const needed = Math.ceil((capacityNano - bucket.nano) / nanoPerMs);
    const accounted = Math.min(elapsedMs, Math.max(0, needed));
    return Math.min(capacityNano, bucket.nano + accounted * nanoPerMs);
  };
  // Insertion order is recency: a key is re-inserted on every hit, so the first entry is the
  // least recently used.
  let buckets = new Map<string, Bucket>();
  let closed = false;

  /** True when room was made. False means every candidate still owes tokens right now. */
  const evict = (instant: number): boolean => {
    let scanned = 0;
    for (const [key, bucket] of buckets) {
      if (balanceAt(bucket, instant) >= capacityNano) {
        buckets.delete(key);
        return true;
      }
      scanned += 1;
      if (scanned >= EVICTION_SCAN) {
        return false;
      }
    }
    return false;
  };

  const acquire = (key: string): QuotaOutcome => {
    try {
      if (!isUsableKey(key)) {
        return { ok: false, reason: "invalid_key" };
      }
      if (closed) {
        return { ok: false, reason: "quota_exceeded" };
      }
      const reading: unknown = now();
      if (typeof reading !== "number" || !Number.isFinite(reading)) {
        // Without a usable clock the refill cannot be accounted for: grant nothing.
        return { ok: false, reason: "quota_exceeded" };
      }
      // Floored to whole milliseconds: a clock of finer resolution would otherwise make the
      // token count fractional and the arithmetic would stop being exact.
      const instant = Math.floor(reading);
      const existing = buckets.get(key);
      let bucket: Bucket;
      if (existing === undefined) {
        if (buckets.size >= maxKeys && !evict(instant)) {
          return { ok: false, reason: "quota_exceeded" };
        }
        bucket = { nano: capacityNano, lastRefillAt: instant };
      } else {
        bucket = { nano: balanceAt(existing, instant), lastRefillAt: instant };
        buckets.delete(key);
      }
      if (bucket.nano < NANO_PER_TOKEN) {
        buckets.set(key, bucket);
        return { ok: false, reason: "quota_exceeded" };
      }
      bucket.nano -= NANO_PER_TOKEN;
      buckets.set(key, bucket);
      return { ok: true, remaining: Math.floor(bucket.nano / NANO_PER_TOKEN) };
    } catch {
      return { ok: false, reason: "quota_exceeded" };
    }
  };

  const close = (): void => {
    closed = true;
    buckets = new Map<string, Bucket>();
  };

  return Object.freeze({ acquire, close, size: (): number => buckets.size });
}
