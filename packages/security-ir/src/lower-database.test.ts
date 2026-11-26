import type { CompileProposal, PolicyIntent } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import { liftToIR, type IRVocabulary } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseEnforcement, databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import {
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_STORAGE,
  NORTH_STAR_VOCABULARY,
} from "./test-support";
import type { DatabasePolicySpec, DbPredicate, SecurityPolicyIR } from "./types";
import { buildRule, type RuleContent } from "./validate";

function irOf(
  proposal: CompileProposal,
  vocabulary: IRVocabulary = NORTH_STAR_VOCABULARY,
): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function cedarOf(ir: SecurityPolicyIR) {
  const result = cedarLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.output;
}

function specOf(ir: SecurityPolicyIR): DatabasePolicySpec {
  const result = databaseLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.output;
}

const SECRECY_GUARD: DbPredicate = {
  op: "not",
  arg: { op: "column_in", column: "data_class", values: ["banking_secrecy"] },
};

describe("databaseLowering: deny-by-default baseline", () => {
  it("creates one role per subject, with every dangerous attribute off and no memberships", () => {
    const spec = specOf(irOf(NORTH_STAR_PROPOSAL));
    expect(spec.roles).toEqual([
      {
        id: "agents:credit_officer",
        agentLabels: ["credit_officer"],
        login: false,
        superuser: false,
        bypassRowLevelSecurity: false,
        createRole: false,
        createDatabase: false,
        replication: false,
        memberOf: [],
      },
    ]);
  });

  it("forces row-level security on every dataset and revokes everything from PUBLIC", () => {
    const spec = specOf(irOf(NORTH_STAR_PROPOSAL));
    expect(spec.tables.map((table) => [table.name, table.rowLevelSecurity])).toEqual([
      ["credit_dossiers", { enabled: true, forced: true }],
      ["payments", { enabled: true, forced: true }],
    ]);
    const baseline = spec.revokes.filter((revoke) => revoke.privileges === "ALL");
    expect(baseline.map((revoke) => [revoke.from, revoke.table])).toEqual([
      ["PUBLIC", "credit_dossiers"],
      ["PUBLIC", "payments"],
    ]);
    expect(spec.grants.some((grant) => grant.grantee === "PUBLIC" || grant.withGrantOption)).toBe(
      false,
    );
    expect(spec.grants.every((grant) => grant.columns !== undefined)).toBe(true);
  });
});

describe("databaseLowering: the north star", () => {
  it("grants the allowed read on the tool's columns, minus the banking-secrecy column", () => {
    const spec = specOf(irOf(NORTH_STAR_PROPOSAL));
    expect(spec.grants).toEqual([
      expect.objectContaining({
        grantee: "agents:credit_officer",
        table: "credit_dossiers",
        privilege: "SELECT",
        columns: ["client_id", "client_name", "credit_score"],
      }),
    ]);
    const columnRevoke = spec.revokes.find((revoke) => revoke.columns !== undefined);
    expect(columnRevoke).toMatchObject({
      from: "PUBLIC",
      table: "credit_dossiers",
      privileges: ["INSERT", "SELECT", "UPDATE"],
      columns: ["secrecy_notes"],
    });
    expect(columnRevoke?.sources).toHaveLength(2);
  });

  it("turns own-branch, on-behalf and hours into a permissive row predicate", () => {
    const spec = specOf(irOf(NORTH_STAR_PROPOSAL));
    const permissive = spec.rowPolicies.filter((policy) => policy.mode === "permissive");
    expect(permissive).toEqual([
      expect.objectContaining({
        table: "credit_dossiers",
        command: "SELECT",
        appliesTo: "agents:credit_officer",
        using: {
          op: "and",
          args: [
            { op: "column_eq_fact", column: "branch", fact: "actor.branch" },
            { op: "fact_present", fact: "actor.id" },
            { op: "fact_int_range", fact: "request.hour", from: 9, to: 18 },
          ],
        },
      }),
    ]);
    expect(spec.sessionFacts.map((entry) => entry.setting)).toEqual([
      "mcpshield.actor_branch",
      "mcpshield.actor_id",
      "mcpshield.request_hour",
    ]);
  });

  it("blocks banking-secrecy rows with restrictive policies on every command, for everyone", () => {
    const spec = specOf(irOf(NORTH_STAR_PROPOSAL));
    const restrictive = spec.rowPolicies.filter((policy) => policy.mode === "restrictive");
    expect(restrictive).toHaveLength(8);
    for (const policy of restrictive) {
      expect(policy.appliesTo).toBe("PUBLIC");
      expect(policy.using ?? policy.withCheck).toEqual(SECRECY_GUARD);
    }
    const insert = restrictive.find((policy) => policy.command === "INSERT");
    expect(insert?.withCheck).toEqual(SECRECY_GUARD);
    expect(insert?.using).toBeUndefined();
  });
});

describe("databaseLowering: operations and projections", () => {
  const vocabulary: IRVocabulary = {
    ...NORTH_STAR_VOCABULARY,
    tools: [...NORTH_STAR_VOCABULARY.tools, { id: "payment-purge", arguments: {} }],
    storage: {
      ...NORTH_STAR_STORAGE,
      toolEffects: [
        ...NORTH_STAR_STORAGE.toolEffects,
        { tool: "payment-purge", dataset: "payments", operation: "delete", columns: [] },
      ],
    },
  };

  it("an allowed write grants INSERT and UPDATE only; DELETE needs an explicit delete effect", () => {
    const spec = specOf(
      irOf(
        {
          kind: "policies",
          rules: [
            {
              effect: "permit",
              principalLabels: ["support"],
              actions: ["invokeTool"],
              resource: { tool: "transfer-funds" },
            },
            {
              effect: "permit",
              principalLabels: ["credit_officer"],
              actions: ["invokeTool"],
              resource: { tool: "payment-purge" },
            },
          ],
        },
        vocabulary,
      ),
    );
    const privileges = spec.grants.map((grant) => [grant.grantee, grant.privilege, grant.columns]);
    expect(privileges).toEqual(
      expect.arrayContaining([
        ["agents:support", "INSERT", ["amount", "payment_id"]],
        ["agents:support", "UPDATE", ["amount", "payment_id"]],
        ["agents:credit_officer", "DELETE", undefined],
      ]),
    );
    expect(spec.grants).toHaveLength(3);
    expect(spec.grants.some((grant) => grant.privilege === "TRUNCATE")).toBe(false);
  });

  it("a denied write also blocks DELETE (denies are broad)", () => {
    const spec = specOf(
      irOf({
        kind: "policies",
        rules: [{ effect: "forbid", actions: ["writeData"], resource: { dataClass: "pii" } }],
      }),
    );
    expect(
      spec.rowPolicies
        .filter((policy) => policy.table === "payments")
        .map((policy) => policy.command),
    ).toEqual(expect.arrayContaining(["DELETE", "INSERT", "UPDATE"]));
  });

  it("drops what the database cannot see: allows over-approximate (partial), denies cannot be enforced (none)", () => {
    const ir = irOf({
      kind: "policies",
      rules: [
        {
          effect: "permit",
          principalLabels: ["support"],
          actions: ["invokeTool"],
          resource: { tool: "transfer-funds" },
          conditions: {
            argumentConstraints: [{ name: "amount", op: "lte", value: 1_000 }],
            hourRange: { from: 9, to: 18 },
          },
        },
        {
          effect: "forbid",
          actions: ["invokeTool"],
          resource: { tool: "transfer-funds" },
          conditions: { argumentConstraints: [{ name: "currency", op: "eq", value: "RUB" }] },
        },
      ],
    });
    const spec = specOf(ir);
    const insert = spec.rowPolicies.find(
      (policy) => policy.command === "INSERT" && policy.mode === "permissive",
    );
    expect(insert?.withCheck).toEqual({
      op: "fact_int_range",
      fact: "request.hour",
      from: 9,
      to: 18,
    });
    expect(spec.rowPolicies.some((policy) => policy.mode === "restrictive")).toBe(false);
    const levels = ir.rules.map((rule) => [rule.effect, databaseEnforcement(rule, ir)]);
    expect(levels).toEqual(
      expect.arrayContaining([
        ["allow", "partial"],
        ["deny", "none"],
      ]),
    );
  });

  it("projects by polarity through not/any", () => {
    const base = irOf(NORTH_STAR_PROPOSAL);
    const deny: RuleContent = {
      effect: "deny",
      subject: { agentLabels: ["support"] },
      actions: ["invoke"],
      target: { kind: "tool", tool: "transfer-funds" },
      condition: {
        kind: "any_of",
        of: [
          {
            kind: "argument",
            name: "currency",
            tests: [{ op: "eq", value: "RUB" }],
            whenAbsent: "fails",
          },
          { kind: "not", of: { kind: "acting_for_user" } },
        ],
      },
      obligations: [],
    };
    const spec = specOf({ ...base, rules: [...base.rules, buildRule(deny)] });
    const restrictive = spec.rowPolicies.filter((policy) => policy.appliesTo === "agents:support");
    // under(any[argument, not acting]) = any[false, not(acting)] = not(acting); stored as not(not acting).
    expect(restrictive.map((policy) => policy.withCheck ?? policy.using)).toEqual([
      { op: "fact_present", fact: "actor.id" },
      { op: "fact_present", fact: "actor.id" },
      { op: "fact_present", fact: "actor.id" },
    ]);
    expect(spec.roles.map((role) => role.id)).toContain("agents:support");
  });

  it("projects branch atoms away on a dataset without a branch column", () => {
    const ir = irOf(NORTH_STAR_PROPOSAL, {
      ...NORTH_STAR_VOCABULARY,
      storage: {
        datasets: [
          {
            id: "credit_dossiers",
            columns: [{ name: "client_id", dataClass: "pii" }, { name: "data_class" }],
            dataClassColumn: "data_class",
          },
        ],
        toolEffects: [
          {
            tool: "credit-dossier-read",
            dataset: "credit_dossiers",
            operation: "read",
            columns: ["client_id"],
          },
        ],
      },
    });
    const spec = specOf(ir);
    const permissive = spec.rowPolicies.find((policy) => policy.mode === "permissive");
    expect(JSON.stringify(permissive?.using)).not.toContain("branch");
    const allow = ir.rules.find((rule) => rule.effect === "allow");
    expect(allow === undefined ? undefined : databaseEnforcement(allow, ir)).toBe("partial");
  });
});

describe("databaseLowering: honest enforcement levels", () => {
  it("two allows with different columns and different rows on one table are only partial", () => {
    const vocabulary: IRVocabulary = {
      ...NORTH_STAR_VOCABULARY,
      tools: [
        { id: "scores", arguments: {} },
        { id: "names", arguments: {} },
      ],
      storage: {
        datasets: NORTH_STAR_STORAGE.datasets,
        toolEffects: [
          {
            tool: "scores",
            dataset: "credit_dossiers",
            operation: "read",
            columns: ["credit_score"],
          },
          {
            tool: "names",
            dataset: "credit_dossiers",
            operation: "read",
            columns: ["client_name"],
          },
        ],
      },
    };
    const mixed = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            actions: ["invokeTool"],
            resource: { tool: "scores" },
            conditions: { hourRange: { from: 9, to: 17 } },
          },
          { effect: "permit", actions: ["invokeTool"], resource: { tool: "names" } },
        ],
      },
      vocabulary,
    );
    // Postgres: SELECT (client_name, credit_score) under `true OR hour in [9,17)`: the score is
    // readable at hour 20, which no IR rule allows. Reported, not hidden.
    expect(mixed.rules.map((rule) => databaseEnforcement(rule, mixed))).toEqual([
      "partial",
      "partial",
    ]);
    const sameColumns = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            actions: ["invokeTool"],
            resource: { tool: "scores" },
            conditions: { hourRange: { from: 9, to: 17 } },
          },
          {
            effect: "permit",
            principalLabels: ["support"],
            actions: ["invokeTool"],
            resource: { tool: "scores" },
          },
        ],
      },
      vocabulary,
    );
    expect(sameColumns.rules.map((rule) => databaseEnforcement(rule, sameColumns))).toEqual([
      "full",
      "full",
    ]);
  });

  it("a deny aimed at one tool is not applied table-wide when another tool shares the table", () => {
    const vocabulary: IRVocabulary = {
      ...NORTH_STAR_VOCABULARY,
      tools: [
        { id: "pay-out", arguments: {} },
        { id: "pay-fix", arguments: {} },
      ],
      storage: {
        datasets: NORTH_STAR_STORAGE.datasets,
        toolEffects: [
          { tool: "pay-out", dataset: "payments", operation: "write", columns: ["amount"] },
          { tool: "pay-fix", dataset: "payments", operation: "write", columns: ["amount"] },
        ],
      },
    };
    const ir = irOf(
      {
        kind: "policies",
        rules: [
          { effect: "forbid", actions: ["invokeTool"], resource: { tool: "pay-out" } },
          {
            effect: "permit",
            principalLabels: ["support"],
            actions: ["invokeTool"],
            resource: { tool: "pay-fix" },
          },
        ],
      },
      vocabulary,
    );
    const spec = specOf(ir);
    expect(spec.rowPolicies.filter((policy) => policy.mode === "restrictive")).toEqual([]);
    expect(spec.grants.map((grant) => grant.privilege)).toEqual(["INSERT", "UPDATE"]);
    expect(ir.rules.map((rule) => [rule.effect, databaseEnforcement(rule, ir)])).toEqual(
      expect.arrayContaining([
        ["deny", "none"],
        ["allow", "full"],
      ]),
    );
    // Alone on the table, the same deny is exact.
    const alone = irOf(
      {
        kind: "policies",
        rules: [{ effect: "forbid", actions: ["invokeTool"], resource: { tool: "pay-out" } }],
      },
      {
        ...vocabulary,
        tools: [vocabulary.tools[0] ?? { id: "pay-out", arguments: {} }],
        storage: {
          datasets: NORTH_STAR_STORAGE.datasets,
          toolEffects: [
            vocabulary.storage?.toolEffects[0] ?? {
              tool: "pay-out",
              dataset: "payments",
              operation: "write",
              columns: ["amount"],
            },
          ],
        },
      },
    );
    expect(alone.rules.map((rule) => databaseEnforcement(rule, alone))).toEqual(["full"]);
    expect(
      specOf(alone).rowPolicies.filter((policy) => policy.mode === "restrictive"),
    ).toHaveLength(3);
  });

  it("a conditional class deny protects rows but cannot withhold classified columns: partial", () => {
    const ir = irOf({
      kind: "policies",
      rules: [
        {
          effect: "forbid",
          principalLabels: ["support"],
          actions: ["readData"],
          resource: { dataClass: "banking_secrecy" },
        },
      ],
    });
    const [deny] = ir.rules;
    expect(deny === undefined ? undefined : databaseEnforcement(deny, ir)).toBe("partial");
    const spec = specOf(ir);
    expect(spec.revokes.filter((revoke) => revoke.columns !== undefined)).toEqual([]);
    expect(spec.rowPolicies.every((policy) => policy.appliesTo === "agents:support")).toBe(true);
  });

  it("refuses role ids Postgres would truncate", () => {
    const long = "l".repeat(60);
    const lifted = liftToIR(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: [long],
            actions: ["invokeTool"],
            resource: { anyTool: true },
          },
        ],
      },
      { tools: [{ id: "t", arguments: {} }], agentLabels: [long], userRoles: [] },
    );
    expect(lifted.ok).toBe(true);
    if (lifted.ok) {
      expect(databaseLowering.lower(lifted.ir)).toEqual({
        ok: false,
        code: "unsupported_identifier",
      });
    }
  });
});

describe("databaseLowering: scale", () => {
  it("lowers and checks a large IR in linear-ish time", () => {
    const datasets = Array.from({ length: 40 }, (_, i) => ({
      id: `d${String(i)}`,
      columns: [
        { name: "a", dataClass: "pii" as const },
        { name: "b" },
        { name: "data_class" },
        { name: "branch" },
      ],
      dataClassColumn: "data_class",
      branchColumn: "branch",
    }));
    const tools = Array.from({ length: 40 }, (_, i) => ({ id: `t${String(i)}`, arguments: {} }));
    const vocabulary: IRVocabulary = {
      tools,
      agentLabels: ["credit_officer", "support"],
      userRoles: ["credit_officer"],
      branches: ["almaty"],
      storage: {
        datasets,
        toolEffects: tools.flatMap((tool, i) => [
          {
            tool: tool.id,
            dataset: `d${String(i)}`,
            operation: "read" as const,
            columns: ["a", "b"],
          },
          {
            tool: tool.id,
            dataset: `d${String((i + 1) % 40)}`,
            operation: "write" as const,
            columns: ["b"],
          },
        ]),
      },
    };
    const rules = tools.flatMap((tool, i): PolicyIntent[] => [
      {
        effect: "permit",
        principalLabels: [i % 2 === 0 ? "credit_officer" : "support"],
        actions: ["invokeTool"],
        resource: { tool: tool.id },
        conditions: { hourRange: { from: i % 12, to: 12 + (i % 12) } },
      },
      i % 3 === 0
        ? {
            effect: "forbid",
            actions: ["invokeTool"],
            resource: { tool: tool.id },
            conditions: { dataClassIn: ["banking_secrecy"] },
          }
        : { effect: "forbid", actions: ["readData"], resource: { dataClass: "banking_secrecy" } },
    ]);
    const ir = irOf({ kind: "policies", rules }, vocabulary);
    expect(ir.rules.length).toBeGreaterThan(50);
    const started = performance.now();
    const spec = specOf(ir);
    const network = networkLowering.lower(ir);
    const dataFlow = dataFlowLowering.lower(ir);
    if (!network.ok || !dataFlow.ok) {
      throw new Error("lowering failed");
    }
    const report = crossLayerCheck(ir, {
      cedar: cedarOf(ir),
      database: spec,
      network: network.output,
      dataFlow: dataFlow.output,
    });
    expect(performance.now() - started).toBeLessThan(10_000);
    expect(report.consistent).toBe(true);
  });
});

describe("databaseLowering: determinism and refusals", () => {
  it("is byte-identical for the same IR and for a permuted proposal", () => {
    const first = JSON.stringify(databaseLowering.lower(irOf(NORTH_STAR_PROPOSAL)));
    expect(JSON.stringify(databaseLowering.lower(irOf(NORTH_STAR_PROPOSAL)))).toBe(first);
    expect(
      JSON.stringify(
        databaseLowering.lower(irOf({ kind: "policies", rules: [...NORTH_STAR_RULES].reverse() })),
      ),
    ).toBe(first);
  });

  it("traces every rule to its grants, row policies and revokes", () => {
    const ir = irOf(NORTH_STAR_PROPOSAL);
    const result = databaseLowering.lower(ir);
    expect(result.ok).toBe(true);
    if (result.ok) {
      const allow = ir.rules.find((rule) => rule.effect === "allow");
      const artifacts = result.trace.find((entry) => entry.ruleId === allow?.id)?.artifacts ?? [];
      expect(artifacts).toContain("grants[0]");
      expect(artifacts.some((artifact) => artifact.startsWith("rowPolicies["))).toBe(true);
    }
  });

  it("refuses labels that cannot name a role, obligations and invalid IR", () => {
    const quoted = liftToIR(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ['a"b'],
            actions: ["invokeTool"],
            resource: { anyTool: true },
          },
        ],
      },
      { tools: [{ id: "t", arguments: {} }], agentLabels: ['a"b'], userRoles: [] },
    );
    expect(quoted.ok).toBe(true);
    if (quoted.ok) {
      expect(databaseLowering.lower(quoted.ir)).toEqual({
        ok: false,
        code: "unsupported_identifier",
      });
    }
    const base = irOf(NORTH_STAR_PROPOSAL);
    const obliged = buildRule({
      effect: "allow",
      subject: { agentLabels: [] },
      actions: ["invoke"],
      target: { kind: "any_tool" },
      condition: { kind: "all_of", of: [] },
      obligations: [{ kind: "co_sign", role: "credit_officer" }],
    });
    expect(databaseLowering.lower({ ...base, rules: [obliged] })).toEqual({
      ok: false,
      code: "unsupported_obligation",
    });
    expect(databaseLowering.lower({ version: "ir-v1" })).toEqual({ ok: false, code: "invalid_ir" });
    expect(databaseLowering.layer).toBe("database");
  });
});
