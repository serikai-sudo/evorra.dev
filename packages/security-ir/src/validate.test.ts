import { describe, expect, it } from "vitest";

import { liftToIR } from "./lift";
import { NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY } from "./test-support";
import type { Condition, IRRule, SecurityPolicyIR } from "./types";
import { buildRule, normalizeCondition, validateIR, type RuleContent } from "./validate";

function northStarIR(): SecurityPolicyIR {
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function withRules(ir: SecurityPolicyIR, rules: readonly IRRule[]): SecurityPolicyIR {
  return { ...ir, rules };
}

const RULE: RuleContent = {
  effect: "allow",
  subject: { agentLabels: ["credit_officer"] },
  actions: ["invoke"],
  target: { kind: "tool", tool: "credit-dossier-read" },
  condition: { kind: "all_of", of: [] },
  obligations: [],
};

describe("validateIR", () => {
  it("accepts a lifted IR and is idempotent", () => {
    const ir = northStarIR();
    const again = validateIR(ir);
    expect(again.ok).toBe(true);
    if (again.ok) {
      expect(JSON.stringify(again.ir)).toBe(JSON.stringify(ir));
      expect(Object.isFrozen(again.ir.rules)).toBe(true);
    }
  });

  it("rejects a rule whose id is not its content address", () => {
    const ir = northStarIR();
    const [first, ...rest] = ir.rules;
    if (first === undefined) {
      throw new Error("no rules");
    }
    const tampered = withRules(ir, [
      { ...first, effect: first.effect === "allow" ? "deny" : "allow" },
      ...rest,
    ]);
    expect(validateIR(tampered)).toEqual({ ok: false, code: "invalid_ir", path: "ir.rules.0.id" });
  });

  it.each<[string, RuleContent]>([
    ["an unknown agent label", { ...RULE, subject: { agentLabels: ["janitor"] } }],
    ["an unknown tool", { ...RULE, target: { kind: "tool", tool: "wire-out" } }],
    ["a data action on a tool", { ...RULE, actions: ["read"] }],
    [
      "an actor atom without acting_for_user",
      { ...RULE, condition: { kind: "all_of", of: [{ kind: "target_branch_is_actor_branch" }] } },
    ],
    [
      "an actor atom directly under not",
      {
        ...RULE,
        condition: { kind: "not", of: { kind: "actor_has_roles", roles: ["credit_officer"] } },
      },
    ],
    [
      "two hour windows in one conjunction",
      {
        ...RULE,
        condition: {
          kind: "all_of",
          of: [
            { kind: "request_hour_in", from: 9, to: 12 },
            { kind: "request_hour_in", from: 13, to: 18 },
          ],
        },
      },
    ],
    [
      "an argument the tool does not declare",
      {
        ...RULE,
        condition: {
          kind: "argument",
          name: "amount",
          tests: [{ op: "gte", value: 1 }],
          whenAbsent: "fails",
        },
      },
    ],
    [
      "contradictory argument tests",
      {
        ...RULE,
        condition: {
          kind: "argument",
          name: "clientId",
          tests: [
            { op: "eq", value: "a" },
            { op: "in", values: ["b"] },
          ],
          whenAbsent: "fails",
        },
      },
    ],
    ["an empty any", { ...RULE, condition: { kind: "any_of", of: [] } }],
  ])("rejects %s", (_name, content) => {
    const ir = northStarIR();
    expect(validateIR(withRules(ir, [...ir.rules, buildRule(content)])).ok).toBe(false);
  });

  it.each(["__proto__", "if", "has", "__secret"])(
    "rejects a tool argument named %s (the engine's identifier rule)",
    (argumentName) => {
      const ir = northStarIR();
      const resources = ir.resources.map((resource) =>
        resource.kind === "tool" && resource.id === "transfer-funds"
          ? {
              ...resource,
              arguments: [
                ...resource.arguments,
                { name: argumentName, type: "long" as const, required: false },
              ],
            }
          : resource,
      );
      const result = validateIR({ ...ir, resources });
      expect(result).toEqual({ ok: false, code: "invalid_ir", path: "ir.resources" });
      expect(Object.hasOwn(Object.prototype, "type")).toBe(false);
    },
  );

  it("rejects destinations with duplicate ids and loopback literals outside the loopback zone", () => {
    const ir = northStarIR();
    const index = ir.resources.findIndex(
      (resource) => resource.kind === "tool" && resource.id === "credit-dossier-read",
    );
    const at = `ir.resources.${String(index)}.endpoints`;
    const withEndpoints = (endpoints: readonly unknown[]) => ({
      ...ir,
      resources: ir.resources.map((resource) =>
        resource.kind === "tool" && resource.id === "credit-dossier-read"
          ? { ...resource, endpoints }
          : resource,
      ),
    });
    const core = {
      id: "core",
      host: "core-banking.internal",
      port: 443,
      protocol: "https",
      zone: "internal",
    };
    expect(validateIR(withEndpoints([core, { ...core, port: 8443 }]))).toEqual({
      ok: false,
      code: "invalid_ir",
      path: at,
    });
    for (const host of ["localhost", "app.localhost", "127.0.0.1", "127.255.0.9", "::1"]) {
      expect(validateIR(withEndpoints([{ ...core, host }]))).toEqual({
        ok: false,
        code: "invalid_ir",
        path: `${at}.0`,
      });
      expect(validateIR(withEndpoints([{ ...core, host, zone: "loopback" }])).ok).toBe(true);
    }
    for (const bad of [
      { ...core, host: "Core" },
      { ...core, host: "-core.internal" },
      { ...core, host: `${"a".repeat(64)}.internal` },
      // Numeric and hex spellings of addresses are not names, and a wildcard needs two labels.
      { ...core, host: "2130706433" },
      { ...core, host: "0x7f.0.0.1" },
      { ...core, host: "*.com" },
      { ...core, host: ":::" },
      { ...core, host: "a:" },
      { ...core, host: "1:2:3:4:5:6:7:8:9" },
      // A non-loopback destination cannot hide in the loopback zone.
      { ...core, zone: "loopback" },
      { ...core, host: "10.0.0.1", zone: "loopback" },
      { ...core, port: 0 },
      { ...core, port: 65_536 },
      { ...core, protocol: "HTTPS" },
      { ...core, zone: "dmz" },
      { ...core, direction: "ingress" },
    ]) {
      expect(validateIR(withEndpoints([bad]))).toMatchObject({ ok: false, code: "invalid_ir" });
    }
    for (const host of ["*.corp.internal", "10.0.0.1", "fe80::1", "a.b-c.d", "127.evil.example"]) {
      expect(validateIR(withEndpoints([{ ...core, host }])).ok).toBe(true);
    }
    // Every spelling of ::1 is loopback; a name that merely starts with 127. is not.
    for (const host of [
      "::1",
      "0::1",
      "0:0:0:0:0:0:0:1",
      "0000:0000:0000:0000:0000:0000:0000:0001",
    ]) {
      expect(validateIR(withEndpoints([{ ...core, host, zone: "loopback" }])).ok).toBe(true);
      expect(validateIR(withEndpoints([{ ...core, host }])).ok).toBe(false);
    }
    expect(
      validateIR(withEndpoints([{ ...core, host: "127.evil.example", zone: "loopback" }])).ok,
    ).toBe(false);
  });

  it("sorts a tool's destinations into canonical order", () => {
    const ir = northStarIR();
    const a = {
      id: "a",
      host: "a.internal",
      port: 443,
      protocol: "https",
      zone: "internal" as const,
    };
    const b = {
      id: "b",
      host: "b.internal",
      port: 443,
      protocol: "https",
      zone: "internal" as const,
    };
    const result = validateIR({
      ...ir,
      resources: ir.resources.map((resource) =>
        resource.kind === "tool" && resource.id === "transfer-funds"
          ? { ...resource, endpoints: [b, a] }
          : resource,
      ),
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      const tool = result.ir.resources.find(
        (resource) => resource.kind === "tool" && resource.id === "transfer-funds",
      );
      expect(tool?.kind === "tool" ? tool.endpoints : []).toEqual([a, b]);
    }
  });

  it("never throws on hostile input", () => {
    const proxy = new Proxy(
      {},
      {
        get: () => {
          throw new Error("trap");
        },
      },
    );
    for (const input of [undefined, null, 42, "ir", [], proxy, { version: "ir-v2" }]) {
      expect(validateIR(input)).toMatchObject({ ok: false, code: "invalid_ir" });
    }
  });
});

describe("normalization", () => {
  it("flattens conjunctions, removes double negation and unwraps singletons", () => {
    const condition: Condition = {
      kind: "all_of",
      of: [
        { kind: "all_of", of: [{ kind: "request_hour_in", from: 9, to: 18 }] },
        { kind: "not", of: { kind: "not", of: { kind: "acting_for_user" } } },
        {
          kind: "any_of",
          of: [{ kind: "target_data_class_in", classes: ["pii", "public", "pii"] }],
        },
      ],
    };
    expect(normalizeCondition(condition)).toEqual({
      kind: "all_of",
      of: [
        { kind: "acting_for_user" },
        { kind: "request_hour_in", from: 9, to: 18 },
        { kind: "target_data_class_in", classes: ["pii", "public"] },
      ],
    });
  });

  it("gives permuted rules the same content address", () => {
    const left = buildRule({
      ...RULE,
      subject: { agentLabels: ["support", "credit_officer"] },
      condition: {
        kind: "all_of",
        of: [
          { kind: "target_branch_in", branches: ["astana", "almaty"] },
          { kind: "acting_for_user" },
        ],
      },
    });
    const right = buildRule({
      ...RULE,
      subject: { agentLabels: ["credit_officer", "support", "support"] },
      condition: {
        kind: "all_of",
        of: [
          { kind: "acting_for_user" },
          { kind: "target_branch_in", branches: ["almaty", "astana"] },
        ],
      },
    });
    expect(left).toEqual(right);
  });
});
