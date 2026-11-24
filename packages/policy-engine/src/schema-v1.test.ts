import { describe, expect, it } from "vitest";

import { loadCedar } from "./cedar-adapter";
import { LIMITS, RESERVED_IDENTIFIERS } from "./input";
import { buildAuthzSchemaV1, SchemaSpecError } from "./schema-v1";
import type { ArgumentSpec } from "./types";

const cedar = await loadCedar();

describe("buildAuthzSchemaV1", () => {
  it("renders a closed ToolArguments record in sorted order", () => {
    const schema = buildAuthzSchemaV1({
      currency: { type: "string", required: true },
      amount: { type: "long" },
    });
    expect(schema).toContain(
      'type ToolArguments = {\n  "amount"?: Long,\n  "currency": String\n};',
    );
  });

  it("is deterministic regardless of key insertion order", () => {
    const first = buildAuthzSchemaV1({ b: { type: "boolean" }, a: { type: "set<long>" } });
    const second = buildAuthzSchemaV1({ a: { type: "set<long>" }, b: { type: "boolean" } });
    expect(first).toBe(second);
  });

  it("renders every argument type into a schema that Cedar accepts", () => {
    const schema = buildAuthzSchemaV1({
      s: { type: "string" },
      l: { type: "long" },
      b: { type: "boolean" },
      ss: { type: "set<string>" },
      sl: { type: "set<long>" },
      sb: { type: "set<boolean>" },
    });
    expect(schema).toContain('"sb"?: Set<Bool>');
    expect(cedar.checkParseSchema(schema)).toEqual({ type: "success" });
  });

  it("renders an empty record when no arguments are declared", () => {
    const schema = buildAuthzSchemaV1({});
    expect(schema).toContain("type ToolArguments = {};");
    expect(schema).toContain("action invokeTool appliesTo");
    expect(cedar.checkParseSchema(schema)).toEqual({ type: "success" });
  });

  it.each([["in"], ["true"], ["__proto__"], ["__cedar"], ["bad-name"], [""], ["a".repeat(65)]])(
    "rejects the argument name %j",
    (name) => {
      const spec = Object.fromEntries([[name, { type: "string" } satisfies ArgumentSpec]]);
      expect(() => buildAuthzSchemaV1(spec)).toThrow(SchemaSpecError);
    },
  );

  it("rejects an unknown argument type and unknown spec fields at runtime", () => {
    const unknownType: ArgumentSpec = { type: "long" };
    Reflect.set(unknownType, "type", "decimal");
    expect(() => buildAuthzSchemaV1({ amount: unknownType })).toThrow(SchemaSpecError);

    const extraField: ArgumentSpec = { type: "long" };
    Reflect.set(extraField, "nullable", true);
    expect(() => buildAuthzSchemaV1({ amount: extraField })).toThrow(SchemaSpecError);
  });

  it("rejects more than LIMITS.maxArguments declarations", () => {
    const spec = Object.fromEntries(
      Array.from({ length: LIMITS.maxArguments + 1 }, (_, i) => [
        `arg${String(i)}`,
        { type: "long" } satisfies ArgumentSpec,
      ]),
    );
    expect(() => buildAuthzSchemaV1(spec)).toThrow(SchemaSpecError);
  });
});

describe("reserved identifiers (proof against the pinned Cedar build)", () => {
  const dotAccess = (name: string): string =>
    `permit (principal, action, resource) when { context.arguments has ${name} && context.arguments.${name} == "x" };`;

  it.each(RESERVED_IDENTIFIERS.map((word) => [word]))("Cedar rejects dot access to %s", (word) => {
    expect(cedar.checkParsePolicySet({ staticPolicies: { p: dotAccess(word) } }).type).toBe(
      "failure",
    );
    expect(() => buildAuthzSchemaV1({ [word]: { type: "string" } })).toThrow(SchemaSpecError);
  });

  it.each([["principal"], ["action"], ["resource"], ["context"], ["permit"], ["when"], ["unless"]])(
    "Cedar accepts dot access to %s, so the builder allows it",
    (word) => {
      expect(cedar.checkParsePolicySet({ staticPolicies: { p: dotAccess(word) } }).type).toBe(
        "success",
      );
      expect(cedar.checkParseSchema(buildAuthzSchemaV1({ [word]: { type: "string" } }))).toEqual({
        type: "success",
      });
    },
  );
});
