import { describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import { canonicalize, computeEventHash, GENESIS_HASH, genesisHash, toHex } from "./hash";
import { buildChain, sampleEvents } from "./test-chain";
import { checkChainSegment } from "./verify";

/** Characters by code point: no raw control or invisible characters in this source file. */
const ch = (...codes: number[]) => String.fromCodePoint(...codes);

// --- Seeded generator (deterministic: same seed, same values) ------------------------------

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ALPHABET = [
  "a",
  "Z",
  "0",
  " ",
  '"',
  "\\",
  "/",
  ch(0x0a),
  ch(0x09),
  ch(0x01),
  ch(0x1f),
  ch(0x7f),
  ch(0x85),
  ch(0xe9),
  ch(0x0436),
  ch(0x20ac),
  ch(0xfb33),
  ch(0x1f600),
  ch(0x1f1f0, 0x1f1ff),
];

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function generator(seed: number) {
  const next = mulberry32(seed);
  const pick = <T>(items: readonly T[]): T => {
    const item = items[Math.floor(next() * items.length)];
    if (item === undefined) {
      throw new Error("empty pick");
    }
    return item;
  };
  const text = (): string =>
    Array.from({ length: Math.floor(next() * 6) }, () => pick(ALPHABET)).join("");
  const number = (): number =>
    pick([
      0,
      -0,
      1,
      -1,
      42,
      Math.floor(next() * 1e6),
      next(),
      -next() * 1e21,
      next() * 1e-9,
      Number.MAX_SAFE_INTEGER,
      5e-324,
    ]);
  const value = (depth: number): Json => {
    // The root is always an object, so the fixtures are diverse documents, not bare scalars.
    const kind = depth === 0 ? 5 : Math.floor(next() * (depth >= 4 ? 4 : 6));
    switch (kind) {
      case 0:
        return null;
      case 1:
        return next() < 0.5;
      case 2:
        return number();
      case 3:
        return text();
      case 4:
        return Array.from({ length: Math.floor(next() * 4) }, () => value(depth + 1));
      default: {
        const object: Record<string, Json> = {};
        for (let index = Math.floor(next() * 5) + (depth === 0 ? 2 : 0); index > 0; index -= 1) {
          object[text()] = value(depth + 1);
        }
        return object;
      }
    }
  };
  return () => value(0);
}

/** Same data, keys inserted in reverse order at every depth. */
function reversedKeys(value: Json): Json {
  if (Array.isArray(value)) {
    return value.map(reversedKeys);
  }
  if (value !== null && typeof value === "object") {
    const copy: Record<string, Json> = {};
    for (const key of Object.keys(value).reverse()) {
      const child = value[key];
      if (child !== undefined) {
        copy[key] = reversedKeys(child);
      }
    }
    return copy;
  }
  return value;
}

function fixtures(seed: number, count: number): Json[] {
  const next = generator(seed);
  return Array.from({ length: count }, () => next());
}

// --- Tests -----------------------------------------------------------------------------------

describe("canonicalize: determinism", () => {
  it("1000 seeded objects: two independent runs give identical output", () => {
    const first = fixtures(20261125, 1000).map(canonicalize);
    const second = fixtures(20261125, 1000).map(canonicalize);
    expect(second).toEqual(first);
    expect(new Set(first).size).toBeGreaterThan(950);
  });

  it("is independent of key insertion order", () => {
    for (const value of fixtures(7, 1000)) {
      expect(canonicalize(reversedKeys(value))).toBe(canonicalize(value));
    }
  });

  it("survives a JSON round trip unchanged (what verify reads back from jsonb)", () => {
    for (const value of fixtures(99, 1000)) {
      const canonical = canonicalize(value);
      expect(canonicalize(JSON.parse(canonical))).toBe(canonical);
    }
  });
});

describe("canonicalize: format", () => {
  it("sorts keys at every depth", () => {
    expect(canonicalize({ b: { z: 1, a: [{ y: true, x: null }] }, a: "1", c: {} })).toBe(
      '{"a":"1","b":{"a":[{"x":null,"y":true}],"z":1},"c":{}}',
    );
  });

  it("sorts by UTF-16 code units (RFC 8785, section 3.2.3)", () => {
    const input = {
      [ch(0x20ac)]: "Euro Sign",
      [ch(0x0d)]: "Carriage Return",
      [ch(0xfb33)]: "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      [ch(0x1f600)]: "Emoji: Grinning Face",
      [ch(0x80)]: "Control",
      [ch(0xf6)]: "Latin Small Letter O With Diaeresis",
    };
    const expected =
      `{"\\r":"Carriage Return","1":"One","${ch(0x80)}":"Control",` +
      `"${ch(0xf6)}":"Latin Small Letter O With Diaeresis","${ch(0x20ac)}":"Euro Sign",` +
      `"${ch(0x1f600)}":"Emoji: Grinning Face","${ch(0xfb33)}":"Hebrew Letter Dalet With Dagesh"}`;
    expect(canonicalize(input)).toBe(expected);
  });

  it("serializes numbers as RFC 8785 does", () => {
    // The RFC literal 333333333.33333329 has more digits than a double keeps; parse it as text.
    expect(canonicalize([Number("333333333.33333329"), 1e30, 4.5, 2e-3, 1e-27])).toBe(
      "[333333333.3333333,1e+30,4.5,0.002,1e-27]",
    );
  });

  it.each([
    ["42.0", 42.0, "42"],
    ["1e2", 1e2, "100"],
    ["-0", -0, "0"],
    ["1e21", 1e21, "1e+21"],
    ["1e-7", 1e-7, "1e-7"],
    ["0.1 + 0.2", 0.1 + 0.2, "0.30000000000000004"],
    ["MAX_SAFE_INTEGER", Number.MAX_SAFE_INTEGER, "9007199254740991"],
    ["5e-324", 5e-324, "5e-324"],
  ])("number %s -> %s", (_case, value, expected) => {
    expect(canonicalize(value)).toBe(expected);
  });

  it("escapes only quote, backslash and C0 controls", () => {
    const input = `q"b\\s/${ch(0x08, 0x09, 0x0a, 0x0c, 0x0d, 0x01, 0x1f, 0x7f, 0x85, 0x2028)}`;
    expect(canonicalize(input)).toBe(
      `"q\\"b\\\\s/\\b\\t\\n\\f\\r\\u0001\\u001f${ch(0x7f, 0x85, 0x2028)}"`,
    );
  });

  it("keeps Unicode, emoji and special characters in keys and values verbatim", () => {
    const key = `ключ ${ch(0x1f600)} "x"`;
    expect(canonicalize({ [key]: `значение ${ch(0x1f1f0, 0x1f1ff)}` })).toBe(
      `{"ключ ${ch(0x1f600)} \\"x\\"":"значение ${ch(0x1f1f0, 0x1f1ff)}"}`,
    );
  });

  it("handles empty containers and null-prototype objects", () => {
    const bare: Record<string, unknown> = {};
    Object.setPrototypeOf(bare, null);
    bare["b"] = [];
    bare["a"] = {};
    expect(canonicalize({})).toBe("{}");
    expect(canonicalize([])).toBe("[]");
    expect(canonicalize([[], {}, [[]]])).toBe("[[],{},[[]]]");
    expect(canonicalize(bare)).toBe('{"a":{},"b":[]}');
    expect(canonicalize("")).toBe('""');
    expect(canonicalize([null, true, false])).toBe("[null,true,false]");
  });
});

describe("canonicalize: rejects what is not plain JSON data", () => {
  const cycle: Record<string, unknown> = {};
  cycle["self"] = cycle;
  let deep: unknown = 1;
  for (let index = 0; index < 65; index += 1) {
    deep = [deep];
  }
  const withGetter = {};
  Object.defineProperty(withGetter, "x", { enumerable: true, get: () => 1 });
  const withHiddenKey = {};
  Object.defineProperty(withHiddenKey, "x", { enumerable: false, value: 1 });
  const sparse: unknown[] = [];
  sparse.length = 3;
  sparse[0] = 1;
  sparse[2] = 3;
  class Point {
    public readonly x = 1;
  }
  const arrayWithExtra: unknown[] = [1];
  Object.assign(arrayWithExtra, { extra: 2 });

  it.each([
    ["undefined", undefined],
    ["undefined inside an object", { a: undefined }],
    ["a function", { f: () => 1 }],
    ["a symbol", Symbol("s")],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["-Infinity", Number.NEGATIVE_INFINITY],
    ["a BigInt", 10n],
    ["a cycle", cycle],
    ["a Date", new Date(0)],
    ["a Map", new Map()],
    ["a class instance", new Point()],
    ["a sparse array", sparse],
    ["an array with extra properties", arrayWithExtra],
    ["a lone high surrogate", ch(0x61, 0xd800)],
    ["a lone low surrogate", ch(0xdc00, 0x61)],
    ["U+0000", ch(0x61, 0x00)],
    ["a getter", withGetter],
    ["a non-enumerable property", withHiddenKey],
    ["a symbol key", { [Symbol("k")]: 1 }],
    ["more than 64 levels", deep],
  ])("%s", (_case, value) => {
    expect(() => canonicalize(value)).toThrow(new AuditError("non_canonicalizable_payload"));
  });

  it("accepts exactly 64 levels", () => {
    let value: unknown = 1;
    for (let index = 0; index < 63; index += 1) {
      value = [value];
    }
    expect(() => canonicalize(value)).not.toThrow();
  });
});

describe("computeEventHash", () => {
  it("GENESIS_HASH is 32 zero bytes", () => {
    expect(GENESIS_HASH).toEqual(new Uint8Array(32));
  });

  it("matches an independently computed SHA-256(genesis || '{}')", () => {
    // python3: hashlib.sha256(bytes(32) + b'{}').hexdigest(); `openssl dgst -sha256` agrees.
    expect(toHex(computeEventHash(GENESIS_HASH, {}))).toBe(
      "fb1634c4e6cd4b1f1afe3ce2d6ef080f7ac5d1f357d723ad4dfca782733b62db",
    );
  });

  it("matches a two-link chain computed independently (Python json + hashlib)", () => {
    const authorize = {
      kind: "authorize",
      requestId: "7b0e7c52-1c1a-4f0e-9d3a-3f6f3c1d2e4b",
      toolName: "credit-dossier-read",
      decision: "allow",
      reasons: ["permit-0001"],
      agentId: "credit-bot",
      onBehalfOf: "aigerim",
      argumentsDigest: "d2b3a1f39c43c6cd6d2c5b8e0f4e6f37b4b0d1c2a3e4f5a6b7c8d9e0f1a2b3c4",
      timestamp: "2026-11-25T10:00:00.000Z",
    };
    const deny = {
      kind: "deny_response",
      requestId: "7b0e7c52-1c1a-4f0e-9d3a-3f6f3c1d2e4b",
      toolName: "credit-dossier-read",
      timestamp: "2026-11-25T10:00:00.001Z",
    };
    expect(canonicalize(authorize)).toBe(
      '{"agentId":"credit-bot","argumentsDigest":"d2b3a1f39c43c6cd6d2c5b8e0f4e6f37b4b0d1c2a3e4f5a6b7c8d9e0f1a2b3c4",' +
        '"decision":"allow","kind":"authorize","onBehalfOf":"aigerim","reasons":["permit-0001"],' +
        '"requestId":"7b0e7c52-1c1a-4f0e-9d3a-3f6f3c1d2e4b","timestamp":"2026-11-25T10:00:00.000Z",' +
        '"toolName":"credit-dossier-read"}',
    );
    const first = computeEventHash(GENESIS_HASH, authorize);
    expect(toHex(first)).toBe("c69dc3ee63aa0883de504b411c94f238177f3a584fd5438ad943bee33e20c2d6");
    expect(toHex(computeEventHash(first, deny))).toBe(
      "a370d9f19f124329c9bd8638a3220592f8e2834d041890c7a142f712b12d5ee2",
    );
  });

  it.each([
    ["31 bytes", new Uint8Array(31)],
    ["33 bytes", new Uint8Array(33)],
    ["a plain array", Array.from({ length: 32 }, () => 0)],
  ])("rejects a prevHash of %s", (_case, prevHash) => {
    expect(() => computeEventHash(prevHash as unknown as Uint8Array, {})).toThrow(
      new AuditError("invalid_argument"),
    );
  });

  it("changes when one bit of prevHash or one character of the payload changes", () => {
    const base = toHex(computeEventHash(genesisHash(), { a: "x" }));
    const flipped = genesisHash();
    flipped[31] = 1;
    expect(toHex(computeEventHash(flipped, { a: "x" }))).not.toBe(base);
    expect(toHex(computeEventHash(genesisHash(), { a: "y" }))).not.toBe(base);
    expect(toHex(computeEventHash(genesisHash(), { a: "x" }))).toBe(base);
  });

  it("is unaffected by mutation of the exported GENESIS_HASH", () => {
    const before = toHex(computeEventHash(genesisHash(), {}));
    GENESIS_HASH[0] = 0xff;
    try {
      expect(genesisHash()).toEqual(new Uint8Array(32));
      expect(toHex(computeEventHash(genesisHash(), {}))).toBe(before);
    } finally {
      GENESIS_HASH[0] = 0;
    }
  });

  it("a chain of 10 events verifies in memory", () => {
    const rows = buildChain(sampleEvents(10));
    const result = checkChainSegment(rows, { nextSequence: 1n, prevHash: genesisHash() });
    expect(result).toMatchObject({ checked: 10 });
    expect(result.hardBreak).toBeUndefined();
    expect(result.anchor.nextSequence).toBe(11n);
    expect(rows.map((row) => row.sequenceNumber)).toEqual(
      Array.from({ length: 10 }, (_, index) => BigInt(index + 1)),
    );
  });
});
