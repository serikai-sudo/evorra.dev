import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import { evaluateIR } from "./semantics";
import {
  membershipsFor,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_VOCABULARY,
  simulateDatabase,
} from "./test-support";
import type {
  CedarBundle,
  ConsistencyReport,
  DatabasePolicySpec,
  DbGrant,
  DbRole,
  SecurityPolicyIR,
} from "./types";

function setup(): { ir: SecurityPolicyIR; cedar: CedarBundle; database: DatabasePolicySpec } {
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const cedar = cedarLowering.lower(lifted.ir);
  const database = databaseLowering.lower(lifted.ir);
  if (!cedar.ok || !database.ok) {
    throw new Error("lowering failed");
  }
  return { ir: lifted.ir, cedar: cedar.output, database: database.output };
}

const { ir, cedar, database } = setup();

function checkDb(changed: DatabasePolicySpec): ConsistencyReport {
  return crossLayerCheck(ir, { cedar, database: changed });
}

function codes(report: ConsistencyReport): string[] {
  return report.findings.map((finding) => `${finding.code}/${finding.detail}`);
}

function withRole(change: Partial<DbRole>): DatabasePolicySpec {
  return { ...database, roles: database.roles.map((role) => ({ ...role, ...change })) };
}

const SELECT_GRANT = database.grants[0] as DbGrant;

/** The same grant without a column list (table-wide). */
function tableLevel(grant: DbGrant): DbGrant {
  return {
    grantee: grant.grantee,
    table: grant.table,
    privilege: grant.privilege,
    withGrantOption: grant.withGrantOption,
    sources: grant.sources,
  };
}

function without(policies: CedarBundle["policies"], id: string): CedarBundle["policies"] {
  return Object.fromEntries(Object.entries(policies).filter(([key]) => key !== id));
}

describe("crossLayerCheck: a consistent pair", () => {
  it("certifies the lowered layers, with full enforcement everywhere", () => {
    const report = crossLayerCheck(ir, { cedar, database });
    expect(report).toEqual({
      consistent: true,
      fullyEnforced: true,
      findings: [],
      enforcement: ir.rules.map((rule) => ({ ruleId: rule.id, cedar: "full", database: "full" })),
    });
  });

  it("does not depend on the order of the layer's elements", () => {
    const shuffled: DatabasePolicySpec = {
      ...database,
      rowPolicies: [...database.rowPolicies].reverse(),
      revokes: [...database.revokes].reverse(),
      sessionFacts: [...database.sessionFacts].reverse(),
    };
    expect(checkDb(shuffled).consistent).toBe(true);
  });
});

describe("crossLayerCheck: coverage gaps (an allow not realized)", () => {
  it("in the database: missing grant, missing columns, missing permissive policy", () => {
    expect(codes(checkDb({ ...database, grants: [] }))).toContain("coverage_gap/grant_missing");
    expect(
      codes(checkDb({ ...database, grants: [{ ...SELECT_GRANT, columns: ["client_id"] }] })),
    ).toContain("coverage_gap/columns_missing");
    const report = checkDb({
      ...database,
      rowPolicies: database.rowPolicies.filter((policy) => policy.mode !== "permissive"),
    });
    expect(codes(report)).toEqual(["coverage_gap/policy_missing"]);
    expect(report.findings[0]?.ruleIds).toEqual(
      ir.rules.filter((rule) => rule.effect === "allow").map((rule) => rule.id),
    );
  });

  it("in Cedar: a missing permit policy", () => {
    const rest = without(cedar.policies, "permit-0001");
    expect(codes(crossLayerCheck(ir, { cedar: { ...cedar, policies: rest }, database }))).toEqual([
      "coverage_gap/policy_missing",
    ]);
  });
});

describe("crossLayerCheck: denies not enforced", () => {
  it("at the database: missing restrictive policy, secrecy column granted, missing revoke, RLS off", () => {
    const withoutSelectGuard = checkDb({
      ...database,
      rowPolicies: database.rowPolicies.filter(
        (policy) =>
          !(
            policy.mode === "restrictive" &&
            policy.command === "SELECT" &&
            policy.table === "credit_dossiers"
          ),
      ),
    });
    expect(codes(withoutSelectGuard)).toEqual(["forbid_not_enforced_at_db/policy_missing"]);
    expect(withoutSelectGuard.findings[0]?.ruleIds).toHaveLength(2);

    const leak = checkDb({
      ...database,
      grants: [{ ...SELECT_GRANT, columns: [...(SELECT_GRANT.columns ?? []), "secrecy_notes"] }],
    });
    expect(codes(leak)).toEqual(["forbid_not_enforced_at_db/forbidden_column_granted"]);

    const noRevoke = checkDb({
      ...database,
      revokes: database.revokes.filter((revoke) => revoke.columns === undefined),
    });
    expect(codes(noRevoke)).toEqual(["forbid_not_enforced_at_db/revoke_missing"]);

    const rlsOff = checkDb({
      ...database,
      tables: database.tables.map((table) => ({
        ...table,
        rowLevelSecurity: { enabled: false, forced: false },
      })),
    });
    expect(codes(rlsOff)).toEqual(
      expect.arrayContaining([
        "excessive_db_privilege/rls_disabled",
        "forbid_not_enforced_at_db/rls_disabled",
      ]),
    );
  });

  it("in Cedar: a missing forbid policy", () => {
    const rest = without(cedar.policies, "forbid-0001");
    expect(codes(crossLayerCheck(ir, { cedar: { ...cedar, policies: rest }, database }))).toEqual([
      "forbid_not_enforced_at_cedar/policy_missing",
    ]);
  });
});

describe("crossLayerCheck: excessive database privilege", () => {
  it.each<[string, Partial<DbRole>, string]>([
    ["BYPASSRLS", { bypassRowLevelSecurity: true }, "bypass_rls"],
    ["SUPERUSER", { superuser: true }, "superuser"],
    ["LOGIN", { login: true }, "login"],
    ["CREATEROLE", { createRole: true }, "create_role"],
    ["role membership", { memberOf: ["pg_read_all_data"] }, "role_membership"],
  ])("flags a role with %s", (_name, change, detail) => {
    const report = checkDb(withRole(change));
    expect(report.consistent).toBe(false);
    expect(codes(report)).toEqual([`excessive_db_privilege/${detail}`]);
  });

  const TABLE_LEVEL = tableLevel(SELECT_GRANT);
  it.each<[string, DbGrant, string]>([
    [
      "a DELETE the IR never allows",
      { ...TABLE_LEVEL, privilege: "DELETE" },
      "privilege_not_permitted",
    ],
    [
      "TRUNCATE (bypasses RLS)",
      { ...TABLE_LEVEL, privilege: "TRUNCATE" },
      "privilege_not_permitted",
    ],
    ["a grant to PUBLIC", { ...SELECT_GRANT, grantee: "PUBLIC" }, "grant_to_public"],
    ["WITH GRANT OPTION", { ...SELECT_GRANT, withGrantOption: true }, "grant_option"],
  ])("flags an extra grant: %s", (_name, grant, detail) => {
    expect(codes(checkDb({ ...database, grants: [...database.grants, grant] }))).toContain(
      `excessive_db_privilege/${detail}`,
    );
  });

  it("flags a table-wide SELECT (it covers columns added later, including secret ones)", () => {
    const tableWide = tableLevel(SELECT_GRANT);
    expect(codes(checkDb({ ...database, grants: [tableWide] }))).toEqual(
      expect.arrayContaining([
        "excessive_db_privilege/table_wide_grant",
        "forbid_not_enforced_at_db/forbidden_column_granted",
      ]),
    );
  });

  it("flags unforced RLS, an agent role owning a table, a missing PUBLIC revoke and a broad permissive policy", () => {
    expect(
      codes(
        checkDb({
          ...database,
          tables: database.tables.map((table, index) =>
            index === 0
              ? { ...table, rowLevelSecurity: { enabled: true, forced: false } }
              : { ...table, owner: "agents:credit_officer" },
          ),
        }),
      ),
    ).toEqual([
      "excessive_db_privilege/owner_is_agent_role",
      "excessive_db_privilege/rls_not_forced",
    ]);
    expect(
      codes(
        checkDb({
          ...database,
          revokes: database.revokes.filter((revoke) => revoke.privileges !== "ALL"),
        }),
      ),
    ).toEqual([
      "excessive_db_privilege/public_not_revoked",
      "excessive_db_privilege/public_not_revoked",
    ]);
    const broad = checkDb({
      ...database,
      rowPolicies: database.rowPolicies.map((policy) =>
        policy.mode === "permissive" ? { ...policy, using: { op: "true" } } : policy,
      ),
    });
    expect(codes(broad)).toEqual([
      "coverage_gap/policy_missing",
      "excessive_db_privilege/permissive_policy_not_permitted",
    ]);
  });
});

describe("crossLayerCheck: unknown references and drift", () => {
  it("names what a layer refers to outside the IR, without echoing it", () => {
    const report = checkDb({
      ...database,
      roles: [
        ...database.roles,
        { ...(database.roles[0] as DbRole), id: "agents:janitor", agentLabels: ["janitor"] },
      ],
      grants: [
        { ...SELECT_GRANT, columns: ["client_id", "client_name", "credit_score", "iban_hidden"] },
      ],
      rowPolicies: [
        ...database.rowPolicies,
        {
          table: "credit_dossiers",
          command: "SELECT",
          mode: "restrictive",
          appliesTo: "PUBLIC",
          using: {
            op: "not",
            arg: { op: "column_in", column: "data_class", values: ["top_secret"] },
          },
          sources: [],
        },
      ],
    });
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        "unknown_reference/unknown_label",
        "unknown_reference/unknown_column",
        "unknown_reference/unknown_data_class",
      ]),
    );
    const text = JSON.stringify(report.findings);
    for (const literal of ["janitor", "iban_hidden", "top_secret", "credit_dossiers"]) {
      expect(text).not.toContain(literal);
    }
  });

  it("flags an extra Cedar permit and the unknown tool it names", () => {
    const extra = `permit (\n  principal is Agent,\n  action == Action::"invokeTool",\n  resource == Tool::"wire-out"\n);`;
    const report = crossLayerCheck(ir, {
      cedar: { ...cedar, policies: { ...cedar.policies, "permit-0002": extra } },
      database,
    });
    expect(codes(report)).toEqual([
      "excessive_cedar_permit/unexpected_permit",
      "unknown_reference/unknown_tool",
    ]);
    expect(JSON.stringify(report.findings)).not.toContain("wire-out");
  });

  it("a permit hidden after a forbid, or an unparsable text, is an excessive permit, not drift", () => {
    const forbid = cedar.policies["forbid-0001"] ?? "";
    const hidden = `${forbid}\npermit (principal, action, resource);`;
    const commented = `// harmless\n${forbid}`;
    const withString = forbid.replace('"banking_secrecy"', '"permit"');
    const report = (text: string) =>
      codes(
        crossLayerCheck(ir, {
          cedar: { ...cedar, policies: { ...cedar.policies, "forbid-0001": text } },
          database,
        }),
      );
    expect(report(hidden)).toEqual([
      "excessive_cedar_permit/unexpected_permit",
      "forbid_not_enforced_at_cedar/policy_missing",
    ]);
    // A comment is not code: the text is still one plain forbid.
    expect(report(commented)).toEqual([
      "forbid_not_enforced_at_cedar/policy_missing",
      "layer_drift/unexpected_forbid",
    ]);
    // A quote inside a comment must not swallow the code after it.
    const quoteInComment = `${forbid} // "\npermit (principal, action, resource); // "`;
    expect(report(quoteInComment)).toEqual([
      "excessive_cedar_permit/unexpected_permit",
      "forbid_not_enforced_at_cedar/policy_missing",
    ]);
    expect(report("not a policy at all")).toEqual([
      "excessive_cedar_permit/unparsed_policy",
      "forbid_not_enforced_at_cedar/policy_missing",
    ]);
    expect(report(withString)).toEqual([
      "forbid_not_enforced_at_cedar/policy_missing",
      "layer_drift/unexpected_forbid",
    ]);
  });

  it("flags a role id Postgres would truncate", () => {
    const long: DbRole = { ...(database.roles[0] as DbRole), id: `agents:${"x".repeat(60)}` };
    expect(codes(checkDb({ ...database, roles: [...database.roles, long] }))).toEqual(
      expect.arrayContaining(["excessive_db_privilege/identifier_too_long"]),
    );
  });

  it("reports deviations that grant nothing as drift", () => {
    const extraRestrictive = checkDb({
      ...database,
      rowPolicies: [
        ...database.rowPolicies,
        {
          table: "payments",
          command: "SELECT",
          mode: "restrictive",
          appliesTo: "PUBLIC",
          using: { op: "false" },
          sources: [],
        },
      ],
    });
    expect(codes(extraRestrictive)).toEqual(["layer_drift/unexpected_restrictive_policy"]);
    expect(
      codes(crossLayerCheck(ir, { cedar: { ...cedar, schema: `${cedar.schema}\n` }, database })),
    ).toEqual(["layer_drift/schema_mismatch"]);
  });
});

describe("crossLayerCheck: fails closed", () => {
  it("returns check_error on invalid input and never throws", () => {
    const trap = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    for (const [irInput, layers] of [
      [ir, undefined],
      [ir, { cedar, database: { ...database, version: "db-v0" } }],
      [ir, trap],
      [trap, { cedar, database }],
      [
        { ...ir, version: "ir-v9" },
        { cedar, database },
      ],
    ] as const) {
      const report = crossLayerCheck(irInput, layers);
      expect(report.consistent).toBe(false);
      expect(report.findings.map((finding) => finding.code)).toEqual(["check_error"]);
    }
  });
});

describe("crossLayerCheck: soundness of the database layer (emulated Postgres)", () => {
  it("the database never allows what the IR denies, and allows what the IR allows on visible columns", () => {
    const labelSets = [[], ["credit_officer"], ["support"], ["credit_officer", "support"]];
    const actors = [
      undefined,
      { roles: ["credit_officer"], branch: "almaty" },
      { roles: [], branch: "astana" },
    ];
    let allowed = 0;
    let checked = 0;
    for (const labels of labelSets) {
      for (const actor of actors) {
        for (const hour of [8, 9, 17, 18]) {
          for (const rowClass of ["pii", "internal", "banking_secrecy"] as const) {
            for (const rowBranch of ["almaty", "astana"]) {
              for (const columns of [
                ["client_id", "credit_score"],
                ["client_id", "secrecy_notes"],
              ]) {
                const session = {
                  roles: membershipsFor(database, labels),
                  facts: {
                    ...(actor === undefined
                      ? {}
                      : {
                          "actor.id": "u-1",
                          "actor.branch": actor.branch,
                          "actor.roles": actor.roles,
                        }),
                    "request.hour": hour,
                  },
                };
                const db = simulateDatabase(database, session, {
                  table: "credit_dossiers",
                  command: "SELECT",
                  columns,
                  row: { data_class: rowClass, branch: rowBranch },
                });
                const reference = evaluateIR(ir, {
                  agentLabels: labels,
                  ...(actor === undefined ? {} : { actor }),
                  action: "invoke",
                  target: { kind: "tool", tool: "credit-dossier-read" },
                  facts: { targetBranch: rowBranch, targetDataClass: rowClass, hour },
                  arguments: { clientId: "c-1" },
                }).decision;
                checked += 1;
                if (db) {
                  allowed += 1;
                  expect(reference).toBe("allow"); // soundness: DB-allow ⇒ IR-allow
                }
                if (reference === "allow" && !columns.includes("secrecy_notes")) {
                  expect(db).toBe(true); // coverage on columns the IR does not classify as secret
                }
                if (columns.includes("secrecy_notes")) {
                  expect(db).toBe(false); // secrecy columns are withheld from every role
                }
              }
            }
          }
        }
      }
    }
    expect(checked).toBe(576);
    expect(allowed).toBeGreaterThan(0);
  });

  it("an excessive spec the check flags is exactly one the emulator lets an attack through", () => {
    const rlsOff: DatabasePolicySpec = {
      ...database,
      tables: database.tables.map((table) => ({
        ...table,
        rowLevelSecurity: { enabled: false, forced: false },
      })),
    };
    const attack = {
      table: "credit_dossiers",
      command: "SELECT" as const,
      columns: ["client_id"],
      row: { data_class: "banking_secrecy", branch: "astana" },
    };
    const session = {
      roles: membershipsFor(rlsOff, ["credit_officer"]),
      facts: { "request.hour": 3 },
    };
    expect(simulateDatabase(database, session, attack)).toBe(false);
    expect(simulateDatabase(rlsOff, session, attack)).toBe(true);
    expect(checkDb(rlsOff).consistent).toBe(false);
  });
});
