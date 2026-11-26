import { buildAuthzSchemaV1, createPolicyEngine } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { evaluateIR } from "./semantics";
import {
  NORTH_STAR_POLICIES,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_VOCABULARY,
} from "./test-support";
import type { Atom, SecurityPolicyIR } from "./types";
import { buildRule, type RuleContent } from "./validate";

function northStarIR(): SecurityPolicyIR {
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function lowered(ir: unknown) {
  const result = cedarLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result;
}

describe("cedarLowering", () => {
  it("renders the north star byte-for-byte like policy-compiler, with the compiler's schema", () => {
    const { output } = lowered(northStarIR());
    expect(output.policies).toEqual(NORTH_STAR_POLICIES);
    expect(Object.keys(output.policies)).toEqual(["forbid-0001", "forbid-0002", "permit-0001"]);
    expect(output.schema).toBe(
      buildAuthzSchemaV1({
        amount: { type: "long" },
        clientId: { type: "string" },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      }),
    );
  });

  it("traces every IR rule to the policy it produced", () => {
    const ir = northStarIR();
    const { trace } = lowered(ir);
    expect(trace.map((entry) => entry.ruleId)).toEqual(ir.rules.map((rule) => rule.id));
    expect(trace.flatMap((entry) => entry.artifacts).sort()).toEqual([
      "forbid-0001",
      "forbid-0002",
      "permit-0001",
    ]);
    const allow = ir.rules.find((rule) => rule.effect === "allow");
    expect(trace.find((entry) => entry.ruleId === allow?.id)?.artifacts).toEqual(["permit-0001"]);
  });

  it("is deterministic: same IR, same bytes; a permuted proposal yields the same bytes", () => {
    const first = JSON.stringify(lowered(northStarIR()));
    const permuted = liftToIR(
      { kind: "policies", rules: [...NORTH_STAR_RULES].reverse() },
      NORTH_STAR_VOCABULARY,
    );
    expect(permuted.ok).toBe(true);
    expect(JSON.stringify(lowered(northStarIR()))).toBe(first);
    if (permuted.ok) {
      expect(JSON.stringify(lowered(permuted.ir))).toBe(first);
    }
  });

  it("renders any/not trees the engine accepts and that decide like the IR", async () => {
    const base = northStarIR();
    const content: RuleContent = {
      effect: "deny",
      subject: { agentLabels: [] },
      actions: ["invoke"],
      target: { kind: "any_tool" },
      condition: {
        kind: "any_of",
        of: [
          { kind: "not", of: { kind: "request_hour_in", from: 6, to: 22 } },
          {
            kind: "all_of",
            of: [
              { kind: "acting_for_user" },
              { kind: "actor_has_roles", roles: ["credit_officer"] },
              { kind: "target_branch_in", branches: ["astana"] },
            ],
          },
        ],
      },
      obligations: [],
    };
    const ir: SecurityPolicyIR = { ...base, rules: [...base.rules, buildRule(content)] };
    const { output, trace } = lowered(ir);
    const text = Object.values(output.policies).find((policy) => policy.includes("||"));
    expect(text).toContain(
      'when {\n  ((context has onBehalfOf && context.onBehalfOf.roles.containsAll(["credit_officer"]) && ["astana"].contains(context.branch)) || !(context.hour >= 6 && context.hour < 22))\n};',
    );
    const engine = await createPolicyEngine();
    expect(engine.validate(output).valid).toBe(true);
    const policyOf = new Map(trace.map(({ ruleId, artifacts }) => [ruleId, artifacts]));
    for (const hour of [5, 6, 10, 21, 22]) {
      for (const branch of ["astana", "almaty"]) {
        const decision = engine.authorize(
          {
            principal: { type: "Agent", id: "a" },
            action: "invokeTool",
            resource: { type: "Tool", id: "credit-dossier-read" },
            context: {
              onBehalfOf: { type: "User", id: "u" },
              branch,
              hour,
              dataClass: "pii",
              arguments: { clientId: "c" },
            },
          },
          {
            ...output,
            entities: [
              { uid: { type: "Agent", id: "a" }, attrs: { labels: ["credit_officer"] } },
              { uid: { type: "User", id: "u" }, attrs: { roles: ["credit_officer"], branch } },
              {
                uid: { type: "Tool", id: "credit-dossier-read" },
                attrs: { server: "s", sensitivity: "h" },
              },
            ],
          },
        );
        const reference = evaluateIR(ir, {
          agentLabels: ["credit_officer"],
          actor: { roles: ["credit_officer"], branch },
          action: "invoke",
          target: { kind: "tool", tool: "credit-dossier-read" },
          facts: { targetBranch: branch, targetDataClass: "pii", hour },
          arguments: { clientId: "c" },
        });
        expect(decision.decision).toBe(reference.decision);
        expect([...decision.reasons].sort()).toEqual(
          [...new Set(reference.rules.flatMap((id) => policyOf.get(id) ?? []))].sort(),
        );
      }
    }
  });

  it("renders `not` over every atom kind as valid Cedar that decides like the IR", async () => {
    const base = northStarIR();
    const engine = await createPolicyEngine();
    const atoms: readonly { readonly atom: Atom; readonly tool: string }[] = [
      { atom: { kind: "acting_for_user" }, tool: "credit-dossier-read" },
      { atom: { kind: "target_branch_in", branches: ["astana"] }, tool: "credit-dossier-read" },
      { atom: { kind: "request_hour_in", from: 9, to: 18 }, tool: "credit-dossier-read" },
      { atom: { kind: "target_data_class_in", classes: ["pii"] }, tool: "credit-dossier-read" },
      // clientId is required by every tool: no guard; amount is optional: `has` guard.
      {
        atom: {
          kind: "argument",
          name: "clientId",
          tests: [{ op: "eq", value: "c-1" }],
          whenAbsent: "fails",
        },
        tool: "credit-dossier-read",
      },
      {
        atom: {
          kind: "argument",
          name: "amount",
          tests: [{ op: "lte", value: 5 }],
          whenAbsent: "fails",
        },
        tool: "transfer-funds",
      },
      {
        atom: {
          kind: "argument",
          name: "amount",
          tests: [{ op: "lte", value: 5 }],
          whenAbsent: "holds",
        },
        tool: "transfer-funds",
      },
    ];
    for (const { atom, tool } of atoms) {
      const rule = buildRule({
        effect: "deny",
        subject: { agentLabels: [] },
        actions: ["invoke"],
        target: { kind: "tool", tool },
        condition: { kind: "not", of: atom },
        obligations: [],
      });
      const ir: SecurityPolicyIR = { ...base, rules: [...base.rules, rule] };
      const { output, trace } = lowered(ir);
      const validation = engine.validate(output);
      expect(validation.errors, JSON.stringify(atom)).toEqual([]);
      const policyOf = new Map(trace.map(({ ruleId, artifacts }) => [ruleId, artifacts]));
      for (const actor of [undefined, { roles: ["credit_officer"], branch: "almaty" }]) {
        for (const hour of [8, 10]) {
          for (const args of [
            { clientId: "c-1" },
            { clientId: "c-2", amount: 3 },
            { clientId: "c-2", amount: 9 },
          ]) {
            const decision = engine.authorize(
              {
                principal: { type: "Agent", id: "a" },
                action: "invokeTool",
                resource: { type: "Tool", id: tool },
                context: {
                  ...(actor === undefined ? {} : { onBehalfOf: { type: "User", id: "u" } }),
                  branch: "almaty",
                  hour,
                  dataClass: "pii",
                  arguments: args,
                },
              },
              {
                ...output,
                entities: [
                  { uid: { type: "Agent", id: "a" }, attrs: { labels: ["credit_officer"] } },
                  {
                    uid: { type: "User", id: "u" },
                    attrs: { roles: ["credit_officer"], branch: "almaty" },
                  },
                  { uid: { type: "Tool", id: tool }, attrs: { server: "s", sensitivity: "h" } },
                ],
              },
            );
            const reference = evaluateIR(ir, {
              agentLabels: ["credit_officer"],
              ...(actor === undefined ? {} : { actor }),
              action: "invoke",
              target: { kind: "tool", tool },
              facts: { targetBranch: "almaty", targetDataClass: "pii", hour },
              arguments: args,
            });
            expect(decision.errors).toEqual([]);
            expect(decision.decision, JSON.stringify({ atom, actor, hour, args })).toBe(
              reference.decision,
            );
            expect([...decision.reasons].sort()).toEqual(
              [...new Set(reference.rules.flatMap((id) => policyOf.get(id) ?? []))].sort(),
            );
          }
        }
      }
    }
  });

  it("fails closed on obligations no layer can enforce", () => {
    const base = northStarIR();
    const withObligation = buildRule({
      effect: "allow",
      subject: { agentLabels: ["credit_officer"] },
      actions: ["invoke"],
      target: { kind: "tool", tool: "transfer-funds" },
      condition: { kind: "all_of", of: [] },
      obligations: [{ kind: "co_sign", role: "credit_officer" }],
    });
    expect(cedarLowering.lower({ ...base, rules: [...base.rules, withObligation] })).toEqual({
      ok: false,
      code: "unsupported_obligation",
    });
  });

  it("refuses invalid IR without throwing", () => {
    const hostile = new Proxy(
      {},
      {
        get: () => {
          throw new Error("trap");
        },
      },
    );
    for (const input of [undefined, {}, hostile, { ...northStarIR(), version: "ir-v0" }]) {
      expect(cedarLowering.lower(input)).toEqual({ ok: false, code: "invalid_ir" });
    }
    expect(cedarLowering.layer).toBe("cedar");
  });
});
