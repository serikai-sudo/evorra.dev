import { describe, expect, it } from "vitest";

import {
  CanonicalError,
  canonicalJson,
  contentId,
  drainThenable,
  isSafeText,
  SNAPSHOT_MAX_DEPTH,
  SNAPSHOT_MAX_NODES,
  snapshotPlain,
} from "./canonical";

describe("canonicalJson", () => {
  it("sorts keys by code units at every level and omits undefined members", () => {
    expect(canonicalJson({ b: 1, a: { d: [true, null], c: "x" }, e: undefined, B: 0 })).toBe(
      '{"B":0,"a":{"c":"x","d":[true,null]},"b":1}',
    );
  });

  it.each([
    ["a float", 1.5],
    ["NaN", Number.NaN],
    ["an unsafe integer", 2 ** 60],
    ["a bigint", 1n],
    ["a function", () => 1],
  ])("rejects %s", (_name, value) => {
    expect(() => canonicalJson({ value })).toThrow(CanonicalError);
  });
});

describe("contentId", () => {
  it("is stable under key order and changes with the content", () => {
    expect(contentId("ir", { a: 1, b: [2] })).toBe(contentId("ir", { b: [2], a: 1 }));
    expect(contentId("ir", { a: 1 })).not.toBe(contentId("ir", { a: 2 }));
    expect(contentId("ir", { a: 1 })).toMatch(/^ir-[0-9a-f]{32}$/);
  });
});

describe("isSafeText", () => {
  it("rejects bidi, invisible and control characters; line breaks only when allowed", () => {
    expect(isSafeText("credit_officer", false)).toBe(true);
    expect(isSafeText(`a${String.fromCodePoint(0x202e)}b`, false)).toBe(false);
    expect(isSafeText(`a${String.fromCodePoint(0x200b)}b`, false)).toBe(false);
    expect(isSafeText("a\u0007b", false)).toBe(false);
    expect(isSafeText("a\nb", false)).toBe(false);
    expect(isSafeText("a\nb", true)).toBe(true);
  });
});

describe("snapshotPlain", () => {
  it("copies plain data into null-prototype objects", () => {
    const result = snapshotPlain({ a: [1, { b: "c" }] });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(Object.getPrototypeOf(result.value)).toBeNull();
      expect(JSON.stringify(result.value)).toBe('{"a":[1,{"b":"c"}]}');
    }
  });

  it("bounds the work a DAG of shared references can cause, and the total size", () => {
    const shared = { leaf: 1 };
    expect(snapshotPlain({ a: shared, b: shared }).ok).toBe(true);
    let node: unknown = { leaf: 1 };
    for (let i = 0; i < 40; i += 1) {
      node = { of: [node, node] };
    }
    const started = performance.now();
    expect(snapshotPlain(node).ok).toBe(false);
    expect(performance.now() - started).toBeLessThan(5_000);
    const wide = Array.from({ length: SNAPSHOT_MAX_NODES + 1 }, () => "x");
    expect(snapshotPlain(wide).ok).toBe(false);
    const big = "y".repeat(1_000_000);
    expect(snapshotPlain(Array.from({ length: 60 }, () => big)).ok).toBe(false);
    expect(snapshotPlain(Array.from({ length: 1_000 }, (_, i) => ({ i, big: "z" }))).ok).toBe(true);
  });

  it("fails closed on getters, proxies, symbols, own __proto__, holes, lone surrogates and depth", () => {
    let ran = false;
    const holey: unknown[] = [1];
    holey[2] = 3;
    const getter = Object.defineProperty({}, "x", {
      enumerable: true,
      get: () => {
        ran = true;
        return 1;
      },
    });
    const hostile = [
      getter,
      new Proxy(
        {},
        {
          ownKeys: () => {
            throw new Error("trap");
          },
        },
      ),
      { [Symbol("s")]: 1 },
      JSON.parse('{"__proto__":{"admin":true}}') as unknown,
      holey,
      { text: "\uD800" },
      new Date(0),
    ];
    for (const input of hostile) {
      expect(snapshotPlain(input).ok).toBe(false);
    }
    expect(ran).toBe(false);
    let deep: unknown = "leaf";
    for (let i = 0; i < SNAPSHOT_MAX_DEPTH + 1; i += 1) {
      deep = [deep];
    }
    expect(snapshotPlain(deep).ok).toBe(false);
  });
});

describe("drainThenable", () => {
  it("observes a rejected answer so it cannot end the process", async () => {
    // Why this exists: every signature check in the system accepts only a literal `true`, and a
    // verifier backed by a key service may answer with a promise. A rejected one that nobody
    // observes is an `unhandledRejection`, and Node exits on it by default — the fail-closed
    // check would become a crash.
    const seen: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      seen.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      drainThenable(Promise.reject(new Error("drained")));
      drainThenable({
        then: (_resolve: unknown, reject: unknown): void => {
          (reject as (value: unknown) => void)(new Error("drained thenable"));
        },
      });
      // A control rejection proves the listener fires at the moment of the assertion below.
      const control = new Error("control: nobody observes this one");
      void Promise.reject(control);
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      expect(seen).toEqual([control]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("ignores everything that is not a thenable, without touching it", () => {
    for (const answer of [true, false, undefined, null, 0, "then", [], {}, Symbol("s")]) {
      expect(() => {
        drainThenable(answer);
      }).not.toThrow();
    }
    // A `then` that is not callable is not a thenable, and a throwing getter is not read twice.
    expect(() => {
      drainThenable({ then: 1 });
    }).not.toThrow();
  });
});
