import { createHash } from "node:crypto";

import { AuditError } from "./errors";

/**
 * Canonical JSON (RFC 8785, JCS) and the SHA-256 hash chain. Pure and deterministic: no I/O,
 * no clock, no randomness; the same value always yields the same bytes, in every process.
 *
 * Stricter than JCS where the store requires it: U+0000 is rejected (Postgres jsonb cannot hold
 * it) and so are lone surrogates (no lossless UTF-8). Everything that is not plain JSON data is
 * rejected instead of being coerced.
 */

const HASH_LENGTH = 32;
const MAX_DEPTH = 64;

/**
 * The `prev_hash` of the first record: 32 zero bytes. Informational: the chain code never reads
 * this (mutable) array, it always builds a fresh one.
 */
export const GENESIS_HASH: Uint8Array = new Uint8Array(HASH_LENGTH);

export function genesisHash(): Uint8Array {
  return new Uint8Array(HASH_LENGTH);
}

function fail(): never {
  throw new AuditError("non_canonicalizable_payload");
}

function compareCodeUnits(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

const SHORT_ESCAPES: Readonly<Record<number, string>> = {
  0x08: "\\b",
  0x09: "\\t",
  0x0a: "\\n",
  0x0c: "\\f",
  0x0d: "\\r",
  0x22: '\\"',
  0x5c: "\\\\",
};

/** JCS string: JSON escapes for `"`, `\` and C0 controls; everything else verbatim. */
function quote(value: string): string {
  let out = '"';
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code === 0) {
      fail();
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        fail();
      }
      out += value.slice(index, index + 2);
      index += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      fail();
    }
    const short = SHORT_ESCAPES[code];
    if (short !== undefined) {
      out += short;
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += value.charAt(index);
    }
  }
  return `${out}"`;
}

function dataValue(holder: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(holder, key);
  if (descriptor === undefined || descriptor.enumerable !== true || !("value" in descriptor)) {
    fail();
  }
  const value: unknown = descriptor.value;
  return value;
}

function writeArray(value: readonly unknown[], out: string[], seen: Set<object>, depth: number) {
  const names = Object.getOwnPropertyNames(value);
  if (names.length !== value.length + 1) {
    // Holes or extra (non-index) properties.
    fail();
  }
  out.push("[");
  for (let index = 0; index < value.length; index += 1) {
    if (index > 0) {
      out.push(",");
    }
    write(dataValue(value, String(index)), out, seen, depth + 1);
  }
  out.push("]");
}

function writeObject(value: object, out: string[], seen: Set<object>, depth: number) {
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    fail();
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    fail();
  }
  const keys = Object.getOwnPropertyNames(value).sort(compareCodeUnits);
  out.push("{");
  keys.forEach((key, index) => {
    if (index > 0) {
      out.push(",");
    }
    out.push(quote(key), ":");
    write(dataValue(value, key), out, seen, depth + 1);
  });
  out.push("}");
}

function write(value: unknown, out: string[], seen: Set<object>, depth: number): void {
  if (value === null) {
    out.push("null");
    return;
  }
  switch (typeof value) {
    case "boolean":
      out.push(value ? "true" : "false");
      return;
    case "number":
      if (!Number.isFinite(value)) {
        fail();
      }
      // ECMAScript Number::toString: the shortest round-trip form; -0 becomes "0".
      out.push(String(value));
      return;
    case "string":
      out.push(quote(value));
      return;
    case "object":
      break;
    default:
      // undefined, function, symbol, bigint
      fail();
  }
  if (depth >= MAX_DEPTH || seen.has(value)) {
    fail();
  }
  seen.add(value);
  if (Array.isArray(value)) {
    writeArray(value, out, seen, depth);
  } else {
    writeObject(value, out, seen, depth);
  }
  seen.delete(value);
}

/**
 * Deterministic serialization of a JSON value: object keys sorted by UTF-16 code units at every
 * depth, numbers in their shortest round-trip form, strings escaped as in RFC 8785.
 * Throws `AuditError("non_canonicalizable_payload")` on anything else.
 */
export function canonicalize(value: unknown): string {
  const out: string[] = [];
  write(value, out, new Set<object>(), 0);
  return out.join("");
}

/** SHA-256(prevHash || UTF-8(canonicalize(payload))), 32 bytes. */
export function computeEventHash(prevHash: Uint8Array, payload: unknown): Uint8Array {
  if (!(prevHash instanceof Uint8Array) || prevHash.length !== HASH_LENGTH) {
    throw new AuditError("invalid_argument");
  }
  const canonical = canonicalize(payload);
  const digest = createHash("sha256").update(prevHash).update(canonical, "utf8").digest();
  return new Uint8Array(digest);
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
