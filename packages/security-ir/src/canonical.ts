import { createHash } from "node:crypto";

/**
 * Deterministic primitives shared by the IR and every lowering: code-unit ordering, canonical
 * JSON (sorted keys) for content addresses and canonical sort keys, and the text-safety rule
 * of policy-compiler (no control, bidi or invisible characters).
 */

/** Locale-independent order over UTF-16 code units. */
export function compareCodeUnits(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

export function sortedUniqueText(values: readonly string[]): string[] {
  return [...new Set(values)].sort(compareCodeUnits);
}

export function sortedUniqueNumbers(values: readonly number[]): number[] {
  return [...new Set(values)].sort((left, right) => left - right);
}

export class CanonicalError extends Error {
  public constructor() {
    super("not canonicalizable");
    this.name = "CanonicalError";
  }
}

const MAX_DEPTH = 64;

function canonicalAt(value: unknown, depth: number): string {
  if (depth > MAX_DEPTH) {
    throw new CanonicalError();
  }
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new CanonicalError();
    }
    return String(value);
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (const item of value as readonly unknown[]) {
      items.push(canonicalAt(item, depth + 1));
    }
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort(compareCodeUnits);
    const entries: string[] = [];
    for (const key of keys) {
      const item: unknown = Reflect.get(value, key);
      if (item === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${canonicalAt(item, depth + 1)}`);
    }
    return `{${entries.join(",")}}`;
  }
  throw new CanonicalError();
}

/**
 * Canonical JSON of plain data: object keys in code-unit order, `undefined` members omitted,
 * safe integers only. Throws CanonicalError on anything else.
 */
export function canonicalJson(value: unknown): string {
  return canonicalAt(value, 0);
}

/** "<prefix>-" + the first 32 hex digits (128 bits) of SHA-256 over the canonical JSON. */
export function contentId(prefix: string, value: unknown): string {
  const digest = createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
  return `${prefix}-${digest.slice(0, 32)}`;
}

/** Sorts by canonical JSON and drops duplicates. */
export function sortedUniqueCanonical<T>(values: readonly T[]): T[] {
  const byKey = new Map<string, T>();
  for (const value of values) {
    byKey.set(canonicalJson(value), value);
  }
  return [...byKey.entries()]
    .sort(([left], [right]) => compareCodeUnits(left, right))
    .map(([, value]) => value);
}

/** Bidi controls and invisible characters: text that renders differently from what it does. */
const INVISIBLE_OR_BIDI: readonly (readonly [number, number])[] = [
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

/** Same rule as policy-compiler: no C0/C1 controls (line breaks optional), bidi or invisibles. */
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

/** Freezes a freshly built plain structure so callers cannot mutate shared results. */
export function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      deepFreeze(Reflect.get(value, key));
    }
  }
  return value;
}

/** Path made of field names known to the schema and indices; other keys become "[key]". */
export function safePath(
  root: string,
  segments: readonly PropertyKey[],
  fields: ReadonlySet<string>,
): string {
  return [
    root,
    ...segments.map((segment) => {
      const text = String(segment);
      return /^\d+$/.test(text) || fields.has(text) ? text : "[key]";
    }),
  ].join(".");
}

// --- Plain-data snapshot ----------------------------------------------------------------------

const LONE_SURROGATE = /[\uD800-\uDFFF]/u;

/** IR and layer documents nest deeper than PDP requests (the engine snapshot stops at 8). */
export const SNAPSHOT_MAX_DEPTH = 48;

export type PlainSnapshot =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly path: readonly PropertyKey[] };

/**
 * Values one snapshot may visit, leaves included (a shared reference is visited once per path,
 * so this also bounds the work a DAG can cause), and the string characters it may scan. The
 * largest layer documents stay far below both.
 */
export const SNAPSHOT_MAX_NODES = 1_000_000;
export const SNAPSHOT_MAX_CHARS = 50_000_000;

type Walk = { nodes: number; chars: number };

function snapshotAt(
  input: unknown,
  path: readonly PropertyKey[],
  depth: number,
  walk: Walk,
): PlainSnapshot {
  const fail: PlainSnapshot = { ok: false, path };
  walk.nodes += 1;
  if (walk.nodes > SNAPSHOT_MAX_NODES) {
    return fail;
  }
  if (typeof input === "string") {
    walk.chars += input.length;
    if (walk.chars > SNAPSHOT_MAX_CHARS || LONE_SURROGATE.test(input)) {
      return fail;
    }
    return { ok: true, value: input };
  }
  if (typeof input === "number" || typeof input === "boolean" || input === null) {
    return { ok: true, value: input };
  }
  if (typeof input !== "object" || depth >= SNAPSHOT_MAX_DEPTH) {
    return fail;
  }
  if (Object.getOwnPropertySymbols(input).length > 0) {
    return fail;
  }
  if (Array.isArray(input)) {
    const length = Object.getOwnPropertyDescriptor(input, "length");
    if (length === undefined || typeof length.value !== "number") {
      return fail;
    }
    const copy: unknown[] = [];
    for (let index = 0; index < length.value; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(input, String(index));
      if (descriptor === undefined || !("value" in descriptor)) {
        return { ok: false, path: [...path, index] };
      }
      const child = snapshotAt(descriptor.value, [...path, index], depth + 1, walk);
      if (!child.ok) {
        return child;
      }
      copy.push(child.value);
    }
    return { ok: true, value: copy };
  }
  const prototype: unknown = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) {
    return fail;
  }
  const copy: Record<string, unknown> = {};
  Object.setPrototypeOf(copy, null);
  for (const key of Object.getOwnPropertyNames(input)) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (
      key === "__proto__" ||
      LONE_SURROGATE.test(key) ||
      descriptor === undefined ||
      descriptor.enumerable !== true ||
      !("value" in descriptor)
    ) {
      return { ok: false, path: [...path, key] };
    }
    const child = snapshotAt(descriptor.value, [...path, key], depth + 1, walk);
    if (!child.ok) {
      return child;
    }
    copy[key] = child.value;
  }
  return { ok: true, value: copy };
}

/**
 * Same contract as policy-engine's snapshotPlainData (own enumerable data properties only, no
 * getters run, no prototypes, no symbols, no own `__proto__`, no holes, well-formed UTF-16),
 * with a depth limit fit for IR documents and a node budget. Fails closed with the offending path.
 */
export function snapshotPlain(input: unknown): PlainSnapshot {
  try {
    return snapshotAt(input, [], 0, { nodes: 0, chars: 0 });
  } catch {
    return { ok: false, path: [] };
  }
}

/**
 * Observes a thenable answer and discards it. A verifier backed by a key service may answer with
 * a promise; a *rejected* one that nobody observes is an `unhandledRejection`, which by default
 * exits the process — a deny would turn into a crash, so the fail-closed check would fail open.
 * Callers still accept only a literal `true`; this merely keeps the discarded answer harmless.
 */
export function drainThenable(answer: unknown): void {
  if (typeof answer !== "object" || answer === null) {
    return;
  }
  const then: unknown = Reflect.get(answer, "then");
  if (typeof then === "function") {
    void Promise.resolve(answer).catch(() => undefined);
  }
}
