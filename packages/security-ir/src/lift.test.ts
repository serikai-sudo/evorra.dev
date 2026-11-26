import type { CompileProposal, PolicyIntent } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { liftToIR, type IRVocabulary } from "./lift";
import {
  BUREAU_ENDPOINT,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_NETWORK,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_STORAGE,
  NORTH_STAR_VOCABULARY,
} from "./test-support";
import type { Atom, IRRule, SecurityPolicyIR } from "./types";

function lift(proposal: unknown, vocabulary: unknown = NORTH_STAR_VOCABULARY): SecurityPolicyIR {
  const result = liftToIR(proposal, vocabulary);
  if (!result.ok) {
    throw new Error(`lift failed: ${result.code}`);
  }
  return result.ir;
}

function single(rule: PolicyIntent, vocabulary?: IRVocabulary): IRRule {
  const [only, ...rest] = lift({ kind: "policies", rules: [rule] }, vocabulary).rules;
  if (only === undefined || rest.length > 0) {
    throw new Error("expected one rule");
  }
  return only;
}

function atoms(rule: IRRule): readonly Atom[] {
  return rule.condition.kind === "all_of"
    ? rule.condition.of.filter(
        (child): child is Atom => !["all_of", "any_of", "not"].includes(child.kind),
      )
    : [];
}

describe("liftToIR: the north star", () => {
  it("normalizes the three intents into backend-agnostic rules", () => {
    const ir = lift(NORTH_STAR_PROPOSAL);
    const byEffect = (effect: "allow" | "deny") =>
      ir.rules.filter((rule) => rule.effect === effect);
    const [allow] = byEffect("allow");
    expect(allow).toMatchObject({
      subject: { agentLabels: ["credit_officer"] },
      actions: ["invoke"],
      target: { kind: "tool", tool: "credit-dossier-read" },
      condition: {
        kind: "all_of",
        // The compiler's implicit precondition becomes an explicit atom.
        of: [
          { kind: "acting_for_user" },
          { kind: "target_branch_is_actor_branch" },
          { kind: "request_hour_in", from: 9, to: 18 },
        ],
      },
      obligations: [],
    });
    expect(byEffect("deny").map((rule) => rule.target)).toEqual(
      expect.arrayContaining([
        { kind: "data", dataClass: "banking_secrecy" },
        { kind: "any_tool" },
      ]),
    );
    for (const rule of ir.rules) {
      expect(rule.id).toMatch(/^ir-[0-9a-f]{32}$/);
    }
  });

  it("declares subjects, all data classes, branches, tools with effects and datasets", () => {
    const ir = lift(NORTH_STAR_PROPOSAL);
    expect(ir.version).toBe("ir-v1");
    // Canonical order (by content): id, then kind.
    expect(ir.subjects).toEqual([
      { kind: "agent_label", id: "credit_officer" },
      { kind: "user_role", id: "credit_officer" },
      { kind: "agent_label", id: "support" },
    ]);
    expect(ir.dataClasses.map((entry) => entry.id)).toEqual([
      "banking_secrecy",
      "internal",
      "pii",
      "public",
    ]);
    expect(ir.branches).toEqual([{ id: "almaty" }, { id: "astana" }]);
    const tool = ir.resources.find(
      (resource) => resource.kind === "tool" && resource.id === "credit-dossier-read",
    );
    expect(tool).toMatchObject({
      arguments: [{ name: "clientId", type: "string", required: true }],
      effects: [
        {
          dataset: "credit_dossiers",
          operation: "read",
          columns: ["client_id", "client_name", "credit_score", "secrecy_notes"],
        },
      ],
    });
    expect(ir.resources.filter((resource) => resource.kind === "dataset")).toHaveLength(2);
  });

  it("contains no backend syntax", () => {
    expect(JSON.stringify(lift(NORTH_STAR_PROPOSAL))).not.toMatch(
      /permit|forbid|Action::|principal is|context\.|invokeTool|readData/,
    );
  });
});

describe("liftToIR: network bindings", () => {
  it("lifts declared destinations onto their tools, sorted, and leaves other tools with none", () => {
    const shuffled = {
      ...NORTH_STAR_FULL_VOCABULARY,
      network: { endpoints: [BUREAU_ENDPOINT, ...NORTH_STAR_NETWORK.endpoints].reverse() },
    };
    const ir = lift(NORTH_STAR_PROPOSAL, shuffled);
    const endpoints = (tool: string) =>
      ir.resources.find((resource) => resource.kind === "tool" && resource.id === tool);
    expect(endpoints("credit-dossier-read")).toMatchObject({
      endpoints: [
        {
          id: "bureau",
          host: "bureau.example.com",
          port: 443,
          protocol: "https",
          zone: "external",
        },
        {
          id: "core-banking",
          host: "core-banking.internal",
          port: 443,
          protocol: "https",
          zone: "internal",
        },
      ],
    });
    expect(endpoints("transfer-funds")).toMatchObject({
      endpoints: [{ id: "payments-api", host: "payments.internal", port: 443, zone: "internal" }],
    });
    // Without a network block every tool has no destination, and the rules are unchanged.
    const bare = lift(NORTH_STAR_PROPOSAL);
    expect(
      bare.resources.every(
        (resource) => resource.kind !== "tool" || resource.endpoints.length === 0,
      ),
    ).toBe(true);
    expect(JSON.stringify(bare.rules)).toBe(JSON.stringify(ir.rules));
    expect(JSON.stringify(ir)).not.toContain("permit");
  });
});

describe("liftToIR: condition kinds", () => {
  it("roles, branch set, hours and data classes become their atoms", () => {
    const rule = single({
      effect: "permit",
      principalLabels: ["support"],
      actions: ["invokeTool"],
      resource: { anyTool: true },
      conditions: {
        onBehalfOfRoles: ["credit_officer"],
        branchIn: ["astana", "almaty"],
        hourRange: { from: 8, to: 20 },
        dataClassIn: ["public", "pii"],
      },
    });
    expect(atoms(rule)).toEqual([
      { kind: "acting_for_user" },
      { kind: "actor_has_roles", roles: ["credit_officer"] },
      { kind: "target_branch_in", branches: ["almaty", "astana"] },
      { kind: "request_hour_in", from: 8, to: 20 },
      { kind: "target_data_class_in", classes: ["pii", "public"] },
    ]);
  });

  it("groups argument constraints per argument and resolves absence semantics", () => {
    const vocabulary: IRVocabulary = {
      tools: [
        {
          id: "transfer-funds",
          arguments: { amount: { type: "long", required: true }, currency: { type: "string" } },
        },
        { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
      ],
      agentLabels: ["payments"],
      userRoles: [],
    };
    const forbid = single(
      {
        effect: "forbid",
        actions: ["invokeTool"],
        resource: { tool: "transfer-funds" },
        conditions: {
          argumentConstraints: [
            { name: "currency", op: "eq", value: "RUB" },
            { name: "amount", op: "lte", value: 9 },
            { name: "amount", op: "gte", value: 1 },
          ],
        },
      },
      vocabulary,
    );
    expect(atoms(forbid)).toEqual([
      {
        kind: "argument",
        name: "amount",
        tests: [
          { op: "gte", value: 1 },
          { op: "lte", value: 9 },
        ],
        whenAbsent: "holds", // required by the tool: missing counts as a hit
      },
      {
        kind: "argument",
        name: "currency",
        tests: [{ op: "eq", value: "RUB" }],
        whenAbsent: "fails",
      },
    ]);
    const permit = single(
      {
        effect: "permit",
        principalLabels: ["payments"],
        actions: ["invokeTool"],
        resource: { tool: "transfer-funds" },
        conditions: { argumentConstraints: [{ name: "amount", op: "lte", value: 9 }] },
      },
      vocabulary,
    );
    expect(atoms(permit)).toEqual([
      { kind: "argument", name: "amount", tests: [{ op: "lte", value: 9 }], whenAbsent: "fails" },
    ]);
  });
});

describe("liftToIR: determinism", () => {
  it("is invariant to rule, label, action and set order, and drops duplicates", () => {
    const permuted: CompileProposal = {
      kind: "policies",
      rules: [
        ...[...NORTH_STAR_RULES].reverse(),
        {
          effect: "forbid",
          actions: ["writeData", "readData"],
          resource: { dataClass: "banking_secrecy" },
        },
        ...NORTH_STAR_RULES,
      ],
    };
    expect(JSON.stringify(lift(permuted))).toBe(JSON.stringify(lift(NORTH_STAR_PROPOSAL)));
    expect(lift(permuted).rules).toHaveLength(3);
  });
});

describe("liftToIR: refusals (fixed codes, never throws)", () => {
  it.each<[string, unknown, string]>([
    ["a clarification", { kind: "clarification", questions: ["Which branch?"] }, "not_policies"],
    [
      "a tool outside the vocabulary",
      {
        kind: "policies",
        rules: [{ effect: "permit", actions: ["invokeTool"], resource: { tool: "wire-out" } }],
      },
      "unknown_reference",
    ],
    [
      "an empty hour window",
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            actions: ["invokeTool"],
            resource: { anyTool: true },
            conditions: { hourRange: { from: 9, to: 9 } },
          },
        ],
      },
      "inconsistent_intent",
    ],
    ["garbage", "permit everything", "invalid_proposal"],
    [
      "an unknown key",
      {
        kind: "policies",
        rules: [
          { effect: "permit", actions: ["invokeTool"], resource: { anyTool: true }, admin: true },
        ],
      },
      "invalid_proposal",
    ],
    [
      "an own __proto__ key",
      JSON.parse('{"kind":"policies","__proto__":{"rules":[]}}') as unknown,
      "invalid_proposal",
    ],
  ])("refuses %s", (_name, proposal, code) => {
    expect(liftToIR(proposal, NORTH_STAR_VOCABULARY)).toMatchObject({ ok: false, code });
  });

  it("reports a path made of schema fields and indices only", () => {
    const result = liftToIR(
      {
        kind: "policies",
        rules: [
          { effect: "permit", actions: ["invokeTool"], resource: { tool: "secret-tool-name" } },
        ],
      },
      NORTH_STAR_VOCABULARY,
    );
    expect(result).toEqual({
      ok: false,
      code: "unknown_reference",
      path: "proposal.rules.0.resource.tool",
    });
  });

  it.each<[string, unknown]>([
    [
      "duplicate tools",
      { ...NORTH_STAR_CONTEXT, tools: [...NORTH_STAR_CONTEXT.tools, ...NORTH_STAR_CONTEXT.tools] },
    ],
    [
      "conflicting argument types",
      {
        ...NORTH_STAR_CONTEXT,
        tools: [
          ...NORTH_STAR_CONTEXT.tools,
          { id: "other", arguments: { clientId: { type: "long" } } },
        ],
      },
    ],
    [
      "a reserved argument name",
      { ...NORTH_STAR_CONTEXT, tools: [{ id: "x", arguments: { if: { type: "long" } } }] },
    ],
    [
      "an effect of an unknown tool",
      {
        ...NORTH_STAR_VOCABULARY,
        storage: {
          ...NORTH_STAR_STORAGE,
          toolEffects: [
            { tool: "ghost", dataset: "payments", operation: "read", columns: ["amount"] },
          ],
        },
      },
    ],
    [
      "an effect on an undeclared column",
      {
        ...NORTH_STAR_VOCABULARY,
        storage: {
          ...NORTH_STAR_STORAGE,
          toolEffects: [
            { tool: "transfer-funds", dataset: "payments", operation: "read", columns: ["iban"] },
          ],
        },
      },
    ],
    [
      "a dataset name that is not a plain SQL identifier",
      {
        ...NORTH_STAR_VOCABULARY,
        storage: {
          datasets: [{ id: "Credit Dossiers", columns: [{ name: "c" }], dataClassColumn: "c" }],
          toolEffects: [],
        },
      },
    ],
    [
      "a destination of an unknown tool",
      { ...NORTH_STAR_VOCABULARY, network: { endpoints: [{ ...BUREAU_ENDPOINT, tool: "ghost" }] } },
    ],
    [
      "two destinations of one tool with the same id",
      {
        ...NORTH_STAR_VOCABULARY,
        network: { endpoints: [BUREAU_ENDPOINT, { ...BUREAU_ENDPOINT, port: 8443 }] },
      },
    ],
    [
      "a destination whose host is not a lowercase name or address",
      {
        ...NORTH_STAR_VOCABULARY,
        network: { endpoints: [{ ...BUREAU_ENDPOINT, host: "Bureau.Example.com" }] },
      },
    ],
    [
      "a loopback address declared outside the loopback zone",
      {
        ...NORTH_STAR_VOCABULARY,
        network: { endpoints: [{ ...BUREAU_ENDPOINT, host: "127.0.0.1", zone: "internal" }] },
      },
    ],
    [
      "a getter",
      Object.defineProperty({ ...NORTH_STAR_CONTEXT }, "tools", {
        enumerable: true,
        get: () => [],
      }),
    ],
  ])("refuses a vocabulary with %s", (_name, vocabulary) => {
    expect(liftToIR(NORTH_STAR_PROPOSAL, vocabulary)).toMatchObject({
      ok: false,
      code: "invalid_vocabulary",
    });
  });

  it("never throws on a hostile proposal", () => {
    const proxy = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    expect(liftToIR(proxy, NORTH_STAR_VOCABULARY)).toMatchObject({ ok: false });
    expect(liftToIR(NORTH_STAR_PROPOSAL, proxy)).toMatchObject({ ok: false });
  });
});
