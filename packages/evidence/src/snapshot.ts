/**
 * Plain-data snapshot of untrusted input, the same discipline as security-ir's: only own
 * enumerable data properties, no prototypes, no getters, no Proxies (their traps run inside the
 * try and are caught), well-formed UTF-16 strings, safe integers, arrays without holes, bounded
 * depth and size. security-ir does not export its snapshot, so the passport carries its own.
 */

export const SNAPSHOT_MAX_DEPTH = 64;
export const SNAPSHOT_MAX_NODES = 2_000_000;
export const SNAPSHOT_MAX_CHARS = 64_000_000;

export type PlainSnapshot = { readonly ok: true; readonly value: unknown } | { readonly ok: false };

class SnapshotError extends Error {}

function isWellFormed(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        return false;
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

type Budget = { nodes: number; chars: number };

function snapshotAt(input: unknown, depth: number, budget: Budget): unknown {
  budget.nodes += 1;
  if (budget.nodes > SNAPSHOT_MAX_NODES || depth > SNAPSHOT_MAX_DEPTH) {
    throw new SnapshotError();
  }
  switch (typeof input) {
    case "string":
      budget.chars += input.length;
      if (budget.chars > SNAPSHOT_MAX_CHARS || !isWellFormed(input)) {
        throw new SnapshotError();
      }
      return input;
    case "number":
      if (!Number.isSafeInteger(input)) {
        throw new SnapshotError();
      }
      return input;
    case "boolean":
      return input;
    case "object":
      break;
    default:
      throw new SnapshotError();
  }
  if (input === null) {
    return null;
  }
  if (Array.isArray(input)) {
    if (Object.getPrototypeOf(input) !== Array.prototype) {
      throw new SnapshotError();
    }
    const copy: unknown[] = [];
    for (let index = 0; index < input.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(input, index);
      if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) {
        throw new SnapshotError();
      }
      copy.push(snapshotAt(descriptor.value, depth + 1, budget));
    }
    return copy;
  }
  const prototype: unknown = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new SnapshotError();
  }
  if (Object.getOwnPropertySymbols(input).length > 0) {
    throw new SnapshotError();
  }
  const copy: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Object.keys(input)) {
    if (key === "__proto__") {
      throw new SnapshotError();
    }
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) {
      throw new SnapshotError();
    }
    if (descriptor.value !== undefined) {
      copy[key] = snapshotAt(descriptor.value, depth + 1, budget);
    }
  }
  return copy;
}

/** Copies plain data; anything else, including a throwing trap, is `{ ok: false }`. */
export function snapshotPlain(input: unknown): PlainSnapshot {
  try {
    return { ok: true, value: snapshotAt(input, 0, { nodes: 0, chars: 0 }) };
  } catch {
    return { ok: false };
  }
}

/** Freezes a plain-data tree in place and returns it. */
export function freezeDeep<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      freezeDeep(Reflect.get(value, key));
    }
  }
  return value;
}

/** Bidi controls and invisible characters (the same table as security-ir and policy-compiler). */
const INVISIBLE_OR_BIDI: readonly (readonly [number, number])[] = [
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

/** No C0/C1 controls (line breaks optional), no bidi or invisible characters. */
export function isSafeText(value: string, allowLineBreaks: boolean): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20) {
      if (allowLineBreaks && (code === 0x09 || code === 0x0a || code === 0x0d)) {
        continue;
      }
      return false;
    }
    if (code >= 0x7f && code <= 0x9f) {
      return false;
    }
    if (INVISIBLE_OR_BIDI.some(([from, to]) => code >= from && code <= to)) {
      return false;
    }
  }
  return true;
}
