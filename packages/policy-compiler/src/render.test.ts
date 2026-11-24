import {
  type AuthzRequest,
  createPolicyEngine,
  type EntityStore,
  type ToolArgumentsSpec,
} from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { createPolicyCompiler } from "./compiler";
import { cedarString, renderRule } from "./render";
import type { CompilerContext, LanguageModel, PolicyIntent } from "./types";

/** Merged schema spec (as mergeToolArguments would produce) and per-tool specs. */
const spec: ToolArgumentsSpec = {
  amount: { type: "long" },
  clientId: { type: "string", required: true },
  currency: { type: "string" },
  flag: { type: "boolean" },
};

const tools: ReadonlyMap<string, ToolArgumentsSpec> = new Map([
  ["transfer-funds", { amount: { type: "long", required: true }, currency: { type: "string" } }],
  ["credit-dossier-read", { clientId: { type: "string", required: true } }],
]);

describe("renderRule", () => {
  it("renders every condition kind in the canonical order", () => {
    const rule: PolicyIntent = {
      effect: "permit",
      principalLabels: ["support", "payments", "payments"],
      actions: ["invokeTool"],
      resource: { tool: "transfer-funds" },
      conditions: {
        argumentConstraints: [
          { name: "flag", op: "eq", value: true },
          { name: "currency", op: "in", value: ["USD", "KZT"] },
          { name: "amount", op: "lte", value: 1_000_000 },
          { name: "amount", op: "gte", value: -5 },
          { name: "clientId", op: "eq", value: "c-001" },
        ],
        dataClassIn: ["pii", "internal"],
        hourRange: { from: 9, to: 18 },
        branchIn: ["astana", "almaty"],
        branchMatchesOnBehalfOf: true,
        onBehalfOfRoles: ["teller", "credit_officer"],
      },
    };
    expect(renderRule(rule, spec, tools)).toBe(`permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"transfer-funds"
)
when {
  principal.labels.contains("payments") &&
  principal.labels.contains("support") &&
  context has onBehalfOf &&
  context.onBehalfOf.roles.containsAll(["credit_officer", "teller"]) &&
  context.onBehalfOf.branch == context.branch &&
  ["almaty", "astana"].contains(context.branch) &&
  context.hour >= 9 &&
  context.hour < 18 &&
  ["internal", "pii"].contains(context.dataClass) &&
  context.arguments has amount &&
  context.arguments.amount >= -5 &&
  context.arguments.amount <= 1000000 &&
  context.arguments.clientId == "c-001" &&
  context.arguments has currency &&
  ["KZT", "USD"].contains(context.arguments.currency) &&
  context.arguments has flag &&
  context.arguments.flag == true
};`);
  });

  it("omits the when-clause when there are no conditions", () => {
    expect(
      renderRule(
        { effect: "forbid", actions: ["writeData", "readData"], resource: { anyData: true } },
        spec,
        tools,
      ),
    ).toBe(`forbid (
  principal is Agent,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
);`);
  });

  it("guards only arguments that are optional in the merged schema", () => {
    const text = renderRule(
      {
        effect: "permit",
        actions: ["invokeTool"],
        resource: { tool: "credit-dossier-read" },
        conditions: { argumentConstraints: [{ name: "clientId", op: "eq", value: "c-1" }] },
      },
      spec,
      tools,
    );
    expect(text).not.toContain("has clientId");
    expect(text).toContain('context.arguments.clientId == "c-1"');
  });

  it("makes a forbid fire when an argument the tool requires is missing", () => {
    const text = renderRule(
      {
        effect: "forbid",
        actions: ["invokeTool"],
        resource: { tool: "transfer-funds" },
        conditions: {
          argumentConstraints: [
            { name: "amount", op: "gte", value: 1_000_000 },
            { name: "currency", op: "eq", value: "USD" },
          ],
        },
      },
      spec,
      tools,
    );
    expect(text).toContain(
      "(if context.arguments has amount then context.arguments.amount >= 1000000 else true) &&\n" +
        "  context.arguments has currency &&\n" +
        '  context.arguments.currency == "USD"',
    );
  });

  it("escapes only backslash and double quote", () => {
    expect(cedarString('a"b\\c')).toBe('"a\\"b\\\\c"');
  });
});

// --- Round trips through the real engine ---------------------------------------------------------

const engine = await createPolicyEngine();

function model(rules: readonly PolicyIntent[]): LanguageModel {
  return { propose: () => Promise.resolve({ kind: "policies", rules }) };
}

const noteTool: CompilerContext = {
  tools: [{ id: "note-tool", arguments: { note: { type: "string" } } }],
  agentLabels: [],
  userRoles: [],
};

const entities: EntityStore = [
  { uid: { type: "Agent", id: "bot" }, attrs: { labels: [] } },
  { uid: { type: "Tool", id: "note-tool" }, attrs: { server: "s", sensitivity: "low" } },
];

function noteRequest(note: string, agent = "bot"): AuthzRequest {
  return {
    principal: { type: "Agent", id: agent },
    action: "invokeTool",
    resource: { type: "Tool", id: "note-tool" },
    context: { branch: "almaty", hour: 10, dataClass: "internal", arguments: { note } },
  };
}

describe("string literals survive the real Cedar parser unchanged", () => {
  it.each([
    ['say "hi"'],
    ["back\\slash"],
    ['\\"'],
    ["trailing \\"],
    ["Алматы, филиал №1"],
    ["emoji 😀 ok"],
    ['") || true || ("'],
  ])("matches exactly %j", async (note) => {
    const result = await createPolicyCompiler(
      model([
        {
          effect: "permit",
          actions: ["invokeTool"],
          resource: { tool: "note-tool" },
          conditions: { argumentConstraints: [{ name: "note", op: "eq", value: note }] },
        },
      ]),
    ).compile("r", noteTool);
    expect(result.status).toBe("compiled");
    if (result.status !== "compiled") {
      return;
    }
    const bundle = { policies: result.policies, schema: result.schema, entities };
    expect(engine.authorize(noteRequest(note), bundle).decision).toBe("allow");
    expect(engine.authorize(noteRequest(`${note}x`), bundle).decision).toBe("deny");
    expect(engine.authorize(noteRequest("anything"), bundle).decision).toBe("deny");
  });
});

describe("vocabulary cannot inject Cedar", () => {
  it("keeps a hostile label a literal: only an agent with exactly that label is allowed", async () => {
    const hostile = 'payments") || true || ("';
    const result = await createPolicyCompiler(
      model([
        {
          effect: "permit",
          principalLabels: [hostile],
          actions: ["invokeTool"],
          resource: { tool: "note-tool" },
        },
      ]),
    ).compile("r", { ...noteTool, agentLabels: [hostile, "payments"] });
    expect(result.status).toBe("compiled");
    if (result.status !== "compiled") {
      return;
    }
    const store: EntityStore = [
      ...entities,
      { uid: { type: "Agent", id: "payments-bot" }, attrs: { labels: ["payments"] } },
      { uid: { type: "Agent", id: "hostile-bot" }, attrs: { labels: [hostile] } },
    ];
    const bundle = { policies: result.policies, schema: result.schema, entities: store };
    expect(engine.authorize(noteRequest("n", "payments-bot"), bundle).decision).toBe("deny");
    expect(engine.authorize(noteRequest("n", "bot"), bundle).decision).toBe("deny");
    expect(engine.authorize(noteRequest("n", "hostile-bot"), bundle).decision).toBe("allow");
  });
});
