import { describe, expect, it } from "vitest";

import { classifyHost, hostMatches, isRequestHost, matchHost } from "./host-match";

/**
 * Spellings an attacker uses to reach a loopback or internal address past a literal allow-list.
 * Each is refused by the IR grammar itself, so the guard never gets to compare it.
 */
const SSRF_SPELLINGS: readonly string[] = [
  "2130706433", // decimal IPv4
  "0x7f.0.0.1", // hex octet
  "0x7f.1", // hex octet, short form (last label all digits)
  "017.0.0.1", // octal octet
  "0177.0.0.1",
  "127.1", // short IPv4
  "127.0.1",
  "127.000.000.001", // leading zeros
  "::ffff:127.0.0.1", // embedded IPv4
  "::ffff:7f00:1", // IPv4-mapped (classifies, but never equals an IPv4 literal; see below)
  "[::1]", // bracketed IPv6
  "::1%lo0", // zone index
  "127.0.0.1:443", // port suffix
  "core-banking.internal:443",
  "Core-Banking.Internal", // case
  "LOCALHOST",
  "core-banking.internal.", // trailing dot
  ".core-banking.internal",
  "core-banking..internal",
  "core-banking.internal/x", // path
  "user@core-banking.internal", // userinfo
  "https://core-banking.internal",
  "core-banking.internal ", // whitespace
  " core-banking.internal",
  "core-banking.internal\u0000",
  "core-banking‮.internal", // bidi override
  "core-banking.internal​", // zero width
  "ｃore-banking.internal", // fullwidth
  "core_banking.internal", // underscore is not a DNS label character
  "-core.internal",
  "core-.internal",
  "", // empty
  "a".repeat(64) + ".internal", // label too long
  "a.".repeat(127) + "b", // host too long
  "*", // bare wildcard
  "*.internal", // wildcard needs two suffix labels
  "*.*.internal",
  "a.*.internal", // wildcard not leading
  "*core-banking.internal",
  "127.evil.example".toUpperCase(),
];

/**
 * Spellings glibc's `inet_aton` would read as 127.0.0.1 but the IR hostname grammar admits as DNS
 * names, because their last label is not all digits. For the guard they are names: they never
 * equal an address literal, so a declared `127.0.0.1` is unreachable through them. Declaring one
 * as an endpoint is an operator error the IR grammar does not catch (noted for security-ir).
 */
const NUMERIC_LOOKING_NAMES: readonly string[] = ["0x7f000001", "0x7f.0x0.0x0.0x1", "0x7f.0x1"];

describe("classifyHost", () => {
  it("classifies each valid literal kind and refuses everything else", () => {
    expect(classifyHost("core-banking.internal")).toEqual({
      kind: "name",
      labels: ["core-banking", "internal"],
    });
    expect(classifyHost("localhost")).toEqual({ kind: "name", labels: ["localhost"] });
    expect(classifyHost("*.internal.example")).toEqual({
      kind: "wildcard",
      suffix: ["internal", "example"],
    });
    expect(classifyHost("127.0.0.1")).toEqual({ kind: "ipv4", address: "127.0.0.1" });
    expect(classifyHost("::1")).toEqual({ kind: "ipv6", groups: [0, 0, 0, 0, 0, 0, 0, 1] });
    expect(classifyHost("::")).toEqual({ kind: "ipv6", groups: [0, 0, 0, 0, 0, 0, 0, 0] });
    expect(classifyHost("1::")).toEqual({ kind: "ipv6", groups: [1, 0, 0, 0, 0, 0, 0, 0] });
    expect(classifyHost("2001:db8::8a2e:370:7334")).toEqual({
      kind: "ipv6",
      groups: [0x2001, 0xdb8, 0, 0, 0, 0x8a2e, 0x370, 0x7334],
    });
    for (const spelling of SSRF_SPELLINGS) {
      if (spelling === "::ffff:7f00:1") {
        continue; // a valid IPv6 literal; its non-equivalence to IPv4 is asserted separately
      }
      expect(classifyHost(spelling), JSON.stringify(spelling)).toBeUndefined();
    }
  });

  it("refuses non-strings and never throws on hostile input", () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("trap");
        },
      },
    );
    for (const input of [undefined, null, 1, true, {}, [], hostile, Symbol("x"), () => "x"]) {
      expect(classifyHost(input)).toBeUndefined();
      expect(isRequestHost(input)).toBe(false);
    }
  });

  it("is deterministic and the result is plain data", () => {
    const first = classifyHost("2001:db8::1");
    for (let round = 0; round < 10; round += 1) {
      expect(classifyHost("2001:db8::1")).toEqual(first);
    }
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
  });
});

describe("hostMatches", () => {
  it("matches a DNS name only against the identical name", () => {
    expect(matchHost("core-banking.internal", "core-banking.internal")).toBe(true);
    expect(matchHost("core-banking.internal", "core-banking.internal2")).toBe(false);
    expect(matchHost("core-banking.internal", "banking.internal")).toBe(false);
    expect(matchHost("core-banking.internal", "x.core-banking.internal")).toBe(false);
    expect(matchHost("core-banking.internal", "core-banking.internal.evil.example")).toBe(false);
    expect(matchHost("core-banking.internal", "internal")).toBe(false);
  });

  it("matches a wildcard against exactly one extra label", () => {
    const pattern = "*.internal.example";
    expect(matchHost(pattern, "a.internal.example")).toBe(true);
    expect(matchHost(pattern, "core-banking.internal.example")).toBe(true);
    expect(matchHost(pattern, "internal.example")).toBe(false);
    expect(matchHost(pattern, "a.b.internal.example")).toBe(false);
    expect(matchHost(pattern, "a.internal.example.evil")).toBe(false);
    expect(matchHost(pattern, "ainternal.example")).toBe(false);
    expect(matchHost(pattern, "a.internal.examplee")).toBe(false);
    expect(matchHost(pattern, "127.0.0.1")).toBe(false);
    expect(matchHost(pattern, "::1")).toBe(false);
  });

  it("never accepts a wildcard as the requested host", () => {
    expect(isRequestHost("*.internal.example")).toBe(false);
    expect(isRequestHost("a.internal.example")).toBe(true);
    expect(matchHost("*.internal.example", "*.internal.example")).toBe(false);
    expect(matchHost("a.internal.example", "*.internal.example")).toBe(false);
    const wildcard = classifyHost("*.internal.example");
    if (wildcard === undefined) {
      throw new Error("fixture");
    }
    expect(hostMatches(wildcard, wildcard)).toBe(false);
  });

  it("matches IPv4 literally", () => {
    expect(matchHost("127.0.0.1", "127.0.0.1")).toBe(true);
    expect(matchHost("127.0.0.1", "127.0.0.2")).toBe(false);
    expect(matchHost("10.0.0.1", "10.0.0.10")).toBe(false);
    expect(matchHost("10.0.0.10", "10.0.0.1")).toBe(false);
  });

  it("matches IPv6 by its eight groups, independent of spelling", () => {
    expect(matchHost("::1", "0:0:0:0:0:0:0:1")).toBe(true);
    expect(matchHost("::1", "0000:0000:0000:0000:0000:0000:0000:0001")).toBe(true);
    expect(matchHost("2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001")).toBe(true);
    expect(matchHost("::1", "::2")).toBe(false);
    expect(matchHost("::1", "::")).toBe(false);
    expect(matchHost("1::", "::1")).toBe(false);
    expect(matchHost("::ffff:7f00:1", "127.0.0.1")).toBe(false);
    expect(matchHost("127.0.0.1", "::ffff:7f00:1")).toBe(false);
    expect(matchHost("::1", "localhost")).toBe(false);
  });

  it("never matches across kinds: three loopback literals are three destinations", () => {
    const literals = ["localhost", "127.0.0.1", "::1"];
    for (const pattern of literals) {
      for (const host of literals) {
        expect(matchHost(pattern, host), `${pattern} vs ${host}`).toBe(pattern === host);
      }
    }
  });

  it("rejects SSRF spellings against loopback and internal destinations", () => {
    for (const pattern of ["127.0.0.1", "::1", "localhost", "core-banking.internal"]) {
      for (const spelling of SSRF_SPELLINGS) {
        expect(matchHost(pattern, spelling), `${pattern} vs ${JSON.stringify(spelling)}`).toBe(
          false,
        );
      }
    }
    for (const spelling of NUMERIC_LOOKING_NAMES) {
      expect(classifyHost(spelling)?.kind, spelling).toBe("name");
      for (const pattern of ["127.0.0.1", "::1", "localhost"]) {
        expect(matchHost(pattern, spelling), `${pattern} vs ${spelling}`).toBe(false);
      }
    }
    // A name that merely starts with a loopback prefix is a name, and a different one.
    expect(classifyHost("127.evil.example")?.kind).toBe("name");
    expect(matchHost("127.0.0.1", "127.evil.example")).toBe(false);
    expect(matchHost("localhost", "localhost.evil.example")).toBe(false);
    expect(matchHost("localhost", "evil.localhost")).toBe(false);
  });
});
