import type {
  NetworkPermit,
  NetworkPolicySpec,
  NetworkRestriction,
  NetworkWithheld,
} from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { createEgressGuard, GUARD_LIMITS } from "./guard";
import { EgressGuardError } from "./types";

function permit(overrides: Partial<NetworkPermit> = {}): NetworkPermit {
  return {
    tool: "credit-dossier-read",
    endpoint: "core-banking",
    host: "core-banking.internal",
    port: 443,
    protocol: "https",
    zone: "internal",
    rule: "ir-allow-1",
    sources: ["ir-allow-1"],
    ...overrides,
  };
}

function spec(parts: {
  permits?: readonly NetworkPermit[];
  restrictions?: readonly NetworkRestriction[];
  withheld?: readonly NetworkWithheld[];
}): NetworkPolicySpec {
  return {
    version: "net-v1",
    defaultAction: "deny",
    permits: parts.permits ?? [],
    restrictions: parts.restrictions ?? [],
    withheld: parts.withheld ?? [],
  };
}

const CORE = {
  tool: "credit-dossier-read",
  host: "core-banking.internal",
  port: 443,
  protocol: "https",
};

function fieldOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof EgressGuardError) {
      expect(error.message).toBe(`invalid_spec: ${error.field}`);
      return error.field;
    }
    throw error;
  }
  throw new Error("expected EgressGuardError");
}

describe("createEgressGuard: decisions", () => {
  it("denies by default: no permits means no tool and no destination", () => {
    const empty = createEgressGuard(spec({}));
    expect(empty.check(CORE)).toEqual({ allowed: false, reason: "unknown_tool" });
    const restrictedOnly = createEgressGuard(
      spec({ restrictions: [{ tool: CORE.tool, rule: "ir-deny-1", sources: ["ir-deny-1"] }] }),
    );
    expect(restrictedOnly.check(CORE)).toEqual({ allowed: false, reason: "no_destination" });
  });

  it("a permit opens exactly its host, port and protocol", () => {
    const guard = createEgressGuard(spec({ permits: [permit()] }));
    expect(guard.check(CORE)).toEqual({
      allowed: true,
      tool: CORE.tool,
      matches: [{ endpoint: "core-banking", zone: "internal" }],
      rules: ["ir-allow-1"],
      restrictions: [],
    });
    expect(guard.check({ ...CORE, port: 8443 })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, protocol: "http" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, host: "core-banking.internal.evil.example" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, tool: "transfer-funds" })).toEqual({
      allowed: false,
      reason: "unknown_tool",
    });
  });

  it("a wildcard permit covers one label and nothing else", () => {
    const guard = createEgressGuard(
      spec({ permits: [permit({ endpoint: "mesh", host: "*.internal.example" })] }),
    );
    const at = (host: string): unknown => guard.check({ ...CORE, host });
    expect(at("core-banking.internal.example")).toMatchObject({ allowed: true });
    expect(at("internal.example")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("a.b.internal.example")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("a.internal.example.evil")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("*.internal.example")).toEqual({ allowed: false, reason: "invalid_request" });
    // A wildcard is filtered on port and protocol like an exact destination.
    expect(guard.check({ ...CORE, host: "a.internal.example", port: 8443 })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, host: "a.internal.example", protocol: "http" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
  });

  it("a permit belongs to its tool: another tool cannot use it, even on a withheld pair", () => {
    const guard = createEgressGuard(
      spec({
        permits: [permit(), permit({ endpoint: "mesh", host: "*.internal.example" })],
        withheld: [
          { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
        ],
      }),
    );
    expect(guard.check(CORE)).toMatchObject({ allowed: true });
    expect(guard.check({ ...CORE, tool: "transfer-funds" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, tool: "transfer-funds", host: "a.internal.example" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, tool: "fx-rates" })).toEqual({
      allowed: false,
      reason: "unknown_tool",
    });
  });

  it("treats prototype-like names as ordinary tool, endpoint and rule ids", () => {
    const guard = createEgressGuard(
      spec({
        permits: [permit({ tool: "constructor", endpoint: "__proto__", rule: "toString" })],
        restrictions: [{ tool: "constructor", rule: "hasOwnProperty", sources: [] }],
        withheld: [{ tool: "toString", endpoint: "valueOf", reason: "tool_not_invocable" }],
      }),
    );
    expect(guard.check({ ...CORE, tool: "constructor" })).toEqual({
      allowed: true,
      tool: "constructor",
      matches: [{ endpoint: "__proto__", zone: "internal" }],
      rules: ["toString"],
      restrictions: ["hasOwnProperty"],
    });
    expect(guard.check({ ...CORE, tool: "__proto__" })).toEqual({
      allowed: false,
      reason: "unknown_tool",
    });
    expect(guard.check({ ...CORE, tool: "toString" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.check({ ...CORE, tool: "valueOf" })).toEqual({
      allowed: false,
      reason: "unknown_tool",
    });
    expect(guard.check(CORE)).toEqual({ allowed: false, reason: "unknown_tool" });
  });

  it("an IPv6 permit matches every spelling of the same address and no other kind", () => {
    const cachePermit = permit({
      endpoint: "cache",
      host: "::1",
      port: 6379,
      protocol: "redis",
      zone: "loopback",
    });
    const guard = createEgressGuard(spec({ permits: [cachePermit] }));
    // Two spellings of one address in one endpoint are one destination, not a conflict.
    expect(() =>
      createEgressGuard(
        spec({ permits: [cachePermit, { ...cachePermit, host: "0:0:0:0:0:0:0:1" }] }),
      ),
    ).not.toThrow();
    const at = (host: string): unknown =>
      guard.check({ ...CORE, host, port: 6379, protocol: "redis" });
    expect(at("::1")).toMatchObject({
      allowed: true,
      matches: [{ endpoint: "cache", zone: "loopback" }],
    });
    expect(at("0:0:0:0:0:0:0:1")).toMatchObject({ allowed: true });
    expect(at("0000:0000:0000:0000:0000:0000:0000:0001")).toMatchObject({ allowed: true });
    expect(at("::2")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("127.0.0.1")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("localhost")).toEqual({ allowed: false, reason: "no_destination" });
    expect(at("::ffff:7f00:1")).toEqual({ allowed: false, reason: "no_destination" });
  });

  it("merges the rules of permits on one destination into one verdict", () => {
    const guard = createEgressGuard(
      spec({
        permits: [
          permit({ rule: "ir-allow-b", sources: ["ir-allow-b"] }),
          permit({ rule: "ir-allow-a", sources: ["ir-allow-a"] }),
          permit({ rule: "ir-allow-b", sources: ["ir-allow-b"] }),
        ],
      }),
    );
    expect(guard.check(CORE)).toEqual({
      allowed: true,
      tool: CORE.tool,
      matches: [{ endpoint: "core-banking", zone: "internal" }],
      rules: ["ir-allow-a", "ir-allow-b"],
      restrictions: [],
    });
  });

  it("reports every matching destination when an exact and a wildcard permit both cover the host", () => {
    const guard = createEgressGuard(
      spec({
        permits: [
          permit({
            endpoint: "mesh",
            host: "*.internal.example",
            rule: "ir-allow-2",
            sources: ["ir-allow-2"],
          }),
          permit({ endpoint: "core", host: "core-banking.internal.example" }),
        ],
      }),
    );
    expect(guard.check({ ...CORE, host: "core-banking.internal.example" })).toEqual({
      allowed: true,
      tool: CORE.tool,
      matches: [
        { endpoint: "core", zone: "internal" },
        { endpoint: "mesh", zone: "internal" },
      ],
      rules: ["ir-allow-1", "ir-allow-2"],
      restrictions: [],
    });
    expect(guard.check({ ...CORE, host: "other.internal.example" })).toMatchObject({
      allowed: true,
      matches: [{ endpoint: "mesh", zone: "internal" }],
      rules: ["ir-allow-2"],
    });
  });

  it("withheld destinations stay closed; restrictions are reported, not applied", () => {
    const guard = createEgressGuard(
      spec({
        permits: [permit()],
        restrictions: [
          { tool: CORE.tool, rule: "ir-deny-2", sources: ["ir-deny-2"] },
          { tool: CORE.tool, rule: "ir-deny-1", sources: ["ir-deny-1"] },
          { tool: "transfer-funds", rule: "ir-deny-1", sources: ["ir-deny-1"] },
        ],
        withheld: [
          { tool: "transfer-funds", endpoint: "payments-api", reason: "tool_not_invocable" },
          { tool: CORE.tool, endpoint: "bureau", reason: "handles_restricted_class" },
        ],
      }),
    );
    expect(guard.check(CORE)).toMatchObject({
      allowed: true,
      restrictions: ["ir-deny-1", "ir-deny-2"],
    });
    expect(guard.check({ ...CORE, host: "bureau.example.com" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(
      guard.check({
        tool: "transfer-funds",
        host: "payments.internal",
        port: 443,
        protocol: "https",
      }),
    ).toEqual({
      allowed: false,
      reason: "no_destination",
    });
  });
});

describe("createEgressGuard: fail-closed boundaries", () => {
  it("refuses malformed requests without throwing", () => {
    const guard = createEgressGuard(spec({ permits: [permit()] }));
    const hostile = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error("trap");
        },
      },
    );
    const invalid: readonly unknown[] = [
      undefined,
      null,
      "core-banking.internal",
      [],
      hostile,
      { ...CORE, extra: 1 },
      { ...CORE, host: undefined },
      { ...CORE, host: "Core-Banking.Internal" },
      { ...CORE, host: "core-banking.internal:443" },
      { ...CORE, host: "*.internal" },
      { ...CORE, host: "*.core-banking.internal" },
      { ...CORE, host: "2130706433" },
      { ...CORE, host: "0x7f.0.0.1" },
      { ...CORE, host: "[::1]" },
      { ...CORE, port: 0 },
      { ...CORE, port: 65_536 },
      { ...CORE, port: 443.5 },
      { ...CORE, port: "443" },
      { ...CORE, protocol: "HTTPS" },
      { ...CORE, protocol: "https:" },
      { ...CORE, protocol: "" },
      { ...CORE, tool: "" },
      { ...CORE, tool: "credit‮-dossier-read" },
      { ...CORE, tool: { toString: () => CORE.tool } },
      Object.create({ ...CORE }),
      Object.defineProperty({ ...CORE }, "host", { get: () => CORE.host, enumerable: true }),
    ];
    for (const [index, request] of invalid.entries()) {
      // Labelled by index: the hostile proxy throws on inspection, which is the point.
      expect(guard.check(request), `invalid[${String(index)}]`).toEqual({
        allowed: false,
        reason: "invalid_request",
      });
    }
  });

  it("refuses an invalid spec synchronously, naming only the field", () => {
    expect(fieldOf(() => createEgressGuard(undefined))).toBe("spec");
    expect(fieldOf(() => createEgressGuard({ ...spec({}), defaultAction: "allow" }))).toBe(
      "defaultAction",
    );
    expect(fieldOf(() => createEgressGuard({ ...spec({}), version: "net-v2" }))).toBe("version");
    // Unknown keys are located, never echoed: they are caller text (log injection, size).
    expect(fieldOf(() => createEgressGuard({ ...spec({}), extra: true }))).toBe("[key]");
    expect(fieldOf(() => createEgressGuard({ ...spec({}), ["evil\nINJECT"]: true }))).toBe("[key]");
    expect(fieldOf(() => createEgressGuard({ ...spec({}), ["k".repeat(100_000)]: true }))).toBe(
      "[key]",
    );
    const nestedExtra: unknown = { ...spec({}), permits: [{ ...permit(), extra: 1 }] };
    expect(fieldOf(() => createEgressGuard(nestedExtra))).toBe("permits.0.[key]");
    const hostileGetter = Object.defineProperty({ ...spec({}) }, "evil\nINJECT", {
      get: () => true,
      enumerable: true,
    });
    expect(fieldOf(() => createEgressGuard(hostileGetter))).toBe("[key]");
    expect(fieldOf(() => createEgressGuard(spec({ permits: [permit({ port: 0 })] })))).toBe(
      "permits.0.port",
    );
    expect(
      fieldOf(() => createEgressGuard(spec({ permits: [permit({ host: "*.example" })] }))),
    ).toBe("permits.0.host");
    expect(
      fieldOf(() => createEgressGuard(spec({ permits: [permit({ host: "Core.Internal" })] }))),
    ).toBe("permits.0.host");
    expect(
      fieldOf(() => createEgressGuard(spec({ permits: [permit({ protocol: "HTTPS" })] }))),
    ).toBe("permits.0.protocol");
    // Zone and host must agree on loopback.
    expect(
      fieldOf(() => createEgressGuard(spec({ permits: [permit({ zone: "loopback" })] }))),
    ).toBe("permits.0.zone");
    expect(
      fieldOf(() =>
        createEgressGuard(spec({ permits: [permit({ host: "127.0.0.1", zone: "internal" })] })),
      ),
    ).toBe("permits.0.zone");
    expect(
      fieldOf(() =>
        createEgressGuard(
          spec({ permits: [permit({ host: "127.evil.example", zone: "loopback" })] }),
        ),
      ),
    ).toBe("permits.0.zone");
    // One endpoint id, one destination.
    expect(
      fieldOf(() =>
        createEgressGuard(spec({ permits: [permit(), permit({ host: "other.internal" })] })),
      ),
    ).toBe("permits.1.endpoint");
    // One destination, one zone.
    expect(
      fieldOf(() =>
        createEgressGuard(
          spec({ permits: [permit(), permit({ endpoint: "core-2", zone: "external" })] }),
        ),
      ),
    ).toBe("permits.1.zone");
    // A withheld pair never has a permit.
    expect(
      fieldOf(() =>
        createEgressGuard(
          spec({
            permits: [permit()],
            withheld: [
              { tool: CORE.tool, endpoint: "core-banking", reason: "handles_restricted_class" },
            ],
          }),
        ),
      ),
    ).toBe("withheld.0");
    expect(
      fieldOf(() =>
        createEgressGuard({
          ...spec({}),
          withheld: [{ tool: CORE.tool, endpoint: "x", reason: "because" }],
        }),
      ),
    ).toBe("withheld.0.reason");
    // Bounds.
    const tooMany = Array.from({ length: GUARD_LIMITS.maxEntries + 1 }, (_, index) =>
      permit({ endpoint: `e${String(index)}`, host: `h${String(index)}.internal` }),
    );
    expect(fieldOf(() => createEgressGuard(spec({ permits: tooMany })))).toBe("permits");
    expect(
      fieldOf(() => createEgressGuard(spec({ permits: [permit({ tool: "x".repeat(257) })] }))),
    ).toBe("permits.0.tool");
    // Not plain data.
    const hostile = new Proxy(spec({}), {
      ownKeys() {
        throw new Error("trap");
      },
    });
    expect(fieldOf(() => createEgressGuard(hostile))).toBe("spec");
    expect(fieldOf(() => createEgressGuard(Object.create(spec({}))))).toBe("spec");
    const withGetter = Object.defineProperty({ ...spec({}) }, "permits", {
      get: () => [],
      enumerable: true,
    });
    expect(fieldOf(() => createEgressGuard(withGetter))).toBe("permits");
  });

  it("is deterministic, frozen, and independent of the caller's spec object afterwards", () => {
    const input = spec({
      permits: [
        permit(),
        permit({ endpoint: "mesh", host: "*.internal.example", rule: "ir-allow-2", sources: [] }),
      ],
      restrictions: [{ tool: CORE.tool, rule: "ir-deny-1", sources: ["ir-deny-1"] }],
    });
    const guard = createEgressGuard(input);
    const first = guard.check(CORE);
    for (let round = 0; round < 10; round += 1) {
      expect(JSON.stringify(guard.check(CORE))).toBe(JSON.stringify(first));
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(guard.spec)).toBe(true);
    expect(Object.isFrozen(guard.spec.permits)).toBe(true);
    expect(Object.isFrozen(guard)).toBe(true);
    if (first.allowed) {
      expect(Object.isFrozen(first.matches)).toBe(true);
      expect(Object.isFrozen(first.rules)).toBe(true);
    } else {
      throw new Error("expected allow");
    }
    // Mutating the input after construction changes nothing: the guard decides over its snapshot.
    (input.permits as NetworkPermit[]).push(
      permit({ endpoint: "evil", host: "evil.example", zone: "external" }),
    );
    expect(guard.check({ ...CORE, host: "evil.example" })).toEqual({
      allowed: false,
      reason: "no_destination",
    });
    expect(guard.spec).not.toBe(input);
    expect(guard.spec.permits).toHaveLength(2);
  });
});
