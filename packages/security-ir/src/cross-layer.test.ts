import { describe, expect, it } from "vitest";

import { crossLayerCheck } from "./cross-layer";
import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { databaseLowering } from "./lower-database";
import { dataFlowLowering } from "./lower-dataflow";
import { networkLowering } from "./lower-network";
import { evaluateIR } from "./semantics";
import {
  HOURS_ONLY_PROPOSAL,
  membershipsFor,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
  simulateDatabase,
} from "./test-support";
import type {
  CedarBundle,
  ConsistencyReport,
  DataClassId,
  DataFlowPolicySpec,
  DatabasePolicySpec,
  DbGrant,
  DbRole,
  NetworkPolicySpec,
  SecurityPolicyIR,
} from "./types";

type Layers = {
  ir: SecurityPolicyIR;
  cedar: CedarBundle;
  database: DatabasePolicySpec;
  network: NetworkPolicySpec;
  dataFlow: DataFlowPolicySpec;
};

function setup(): Layers {
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const cedar = cedarLowering.lower(lifted.ir);
  const database = databaseLowering.lower(lifted.ir);
  const network = networkLowering.lower(lifted.ir);
  const dataFlow = dataFlowLowering.lower(lifted.ir);
  if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
    throw new Error("lowering failed");
  }
  return {
    ir: lifted.ir,
    cedar: cedar.output,
    database: database.output,
    network: network.output,
    dataFlow: dataFlow.output,
  };
}

const { ir, cedar, database, network, dataFlow } = setup();

function checkDb(changed: DatabasePolicySpec): ConsistencyReport {
  return crossLayerCheck(ir, { cedar, database: changed, network, dataFlow });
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
    const report = crossLayerCheck(ir, { cedar, database, network, dataFlow });
    expect(report).toEqual({
      consistent: true,
      fullyEnforced: true,
      findings: [],
      enforcement: ir.rules.map((rule) => ({
        ruleId: rule.id,
        cedar: "full",
        database: "full",
        network: rule.target.kind === "data" ? "not_applicable" : "full",
        dataFlow: "full",
      })),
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
    expect(
      codes(
        crossLayerCheck(ir, { cedar: { ...cedar, policies: rest }, database, network, dataFlow }),
      ),
    ).toEqual(["coverage_gap/policy_missing"]);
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
    expect(
      codes(
        crossLayerCheck(ir, { cedar: { ...cedar, policies: rest }, database, network, dataFlow }),
      ),
    ).toEqual(["forbid_not_enforced_at_cedar/policy_missing"]);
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
      network,
      dataFlow,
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
          network,
          dataFlow,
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
      codes(
        crossLayerCheck(ir, {
          cedar: { ...cedar, schema: `${cedar.schema}\n` },
          database,
          network,
          dataFlow,
        }),
      ),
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
      [ir, { cedar, database: { ...database, version: "db-v0" }, network, dataFlow }],
      [ir, trap],
      [trap, { cedar, database, network, dataFlow }],
      [
        { ...ir, version: "ir-v9" },
        { cedar, database, network, dataFlow },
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

// --- Network and data-flow layers (step 4.2) ------------------------------------------------

function checkNet(changed: NetworkPolicySpec): ConsistencyReport {
  return crossLayerCheck(ir, { cedar, database, network: changed, dataFlow });
}

function checkFlow(changed: DataFlowPolicySpec): ConsistencyReport {
  return crossLayerCheck(ir, { cedar, database, network, dataFlow: changed });
}

function withExternalLayers(): Layers {
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const lowered = {
    cedar: cedarLowering.lower(lifted.ir),
    database: databaseLowering.lower(lifted.ir),
    network: networkLowering.lower(lifted.ir),
    dataFlow: dataFlowLowering.lower(lifted.ir),
  };
  if (!lowered.cedar.ok || !lowered.database.ok || !lowered.network.ok || !lowered.dataFlow.ok) {
    throw new Error("lowering failed");
  }
  return {
    ir: lifted.ir,
    cedar: lowered.cedar.output,
    database: lowered.database.output,
    network: lowered.network.output,
    dataFlow: lowered.dataFlow.output,
  };
}

const ALLOW = ir.rules.find((rule) => rule.effect === "allow")?.id ?? "";
const TOOL_DENY = ir.rules.find((rule) => rule.target.kind === "any_tool")?.id ?? "";
const DATA_DENY = ir.rules.find((rule) => rule.target.kind === "data")?.id ?? "";
const PERMIT = network.permits[0];
if (PERMIT === undefined) {
  throw new Error("no permit");
}
const DOSSIER = { kind: "tool", tool: "credit-dossier-read" } as const;

describe("crossLayerCheck: secrecy can egress (defence in depth broken)", () => {
  it("an external destination opened for a tool that handles banking secrecy", () => {
    const { ir: external, ...layers } = withExternalLayers();
    const report = crossLayerCheck(external, {
      ...layers,
      network: {
        ...layers.network,
        permits: [
          ...layers.network.permits,
          { ...PERMIT, endpoint: "bureau", host: "bureau.example.com", zone: "external" },
        ],
      },
    });
    expect(report.consistent).toBe(false);
    expect(report.fullyEnforced).toBe(false);
    const findings = report.findings.filter((finding) => finding.code === "secrecy_can_egress");
    expect(findings.map((finding) => finding.detail)).toEqual([
      "external_endpoint",
      "external_endpoint",
    ]);
    // Both denies that restrict banking secrecy are named; nothing else from the layer is echoed.
    expect(findings[0]?.ruleIds).toEqual([TOOL_DENY, DATA_DENY].sort());
    expect(JSON.stringify(report.findings)).not.toContain("bureau");
  });

  it("a missing restriction for the deny that names the restricted class", () => {
    const report = checkNet({ ...network, restrictions: [] });
    expect(codes(report)).toContain("secrecy_can_egress/restriction_missing");
    // The oracle sees the same hole: a banking-secrecy request would reach the upstream.
    expect(codes(report)).toContain("secrecy_can_egress/restricted_request");
    expect(
      report.findings
        .filter((finding) => finding.code === "secrecy_can_egress")
        .every((finding) => finding.ruleIds.includes(TOOL_DENY)),
    ).toBe(true);
  });

  it("a flow of the restricted class to the agent or to the outside", () => {
    for (const sink of ["agent_response", "external_network"] as const) {
      const report = checkFlow({
        ...dataFlow,
        flows: [
          ...dataFlow.flows,
          { label: "banking_secrecy", sink, via: DOSSIER, sources: [ALLOW] },
        ],
      });
      expect(codes(report)).toEqual(["secrecy_can_egress/flow"]);
      expect(report.findings[0]?.ruleIds).toEqual([TOOL_DENY, DATA_DENY].sort());
    }
    // Into another tool it is "merely" a flow the IR never sanctions.
    const other = checkFlow({
      ...dataFlow,
      flows: [
        ...dataFlow.flows,
        { label: "banking_secrecy", sink: "other_tool", via: DOSSIER, sources: [] },
      ],
    });
    expect(codes(other)).toEqual(["dataflow_sink_not_restricted/flow_not_admissible"]);
  });
});

describe("crossLayerCheck: network egress too broad", () => {
  it("allow by default", () => {
    const report = checkNet({ ...network, defaultAction: "allow" } as unknown as NetworkPolicySpec);
    expect(codes(report)).toContain("network_egress_too_broad/default_allow");
    // With the default open, every lattice request not covered by the permit gets through.
    expect(codes(report)).toContain("network_egress_too_broad/egress_not_admissible");
  });

  it("a permit whose rule is a deny, a data rule, or a destination that does not match the IR", () => {
    expect(codes(checkNet({ ...network, permits: [{ ...PERMIT, rule: TOOL_DENY }] }))).toEqual([
      "coverage_gap/egress_missing",
      "coverage_gap/egress_missing",
      "network_egress_too_broad/rule_not_applicable",
    ]);
    expect(codes(checkNet({ ...network, permits: [{ ...PERMIT, rule: DATA_DENY }] }))).toContain(
      "network_egress_too_broad/rule_not_applicable",
    );
    for (const spoofed of [
      { ...PERMIT, port: 8443 },
      { ...PERMIT, zone: "external" as const },
      { ...PERMIT, host: "core-banking.example.com" },
      { ...PERMIT, protocol: "http" },
    ]) {
      expect(codes(checkNet({ ...network, permits: [spoofed] }))).toEqual([
        "network_egress_too_broad/endpoint_mismatch",
      ]);
    }
  });

  it("a permit for a tool no rule can allow, and a missing restriction for an hour-only deny", () => {
    const report = checkNet({
      ...network,
      permits: [
        ...network.permits,
        { ...PERMIT, tool: "transfer-funds", endpoint: "payments-api", host: "payments.internal" },
      ],
    });
    expect(codes(report)).toEqual(
      expect.arrayContaining([
        "network_egress_too_broad/tool_not_invocable",
        "network_egress_too_broad/rule_not_applicable",
      ]),
    );
    const hoursLifted = liftToIR(HOURS_ONLY_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
    if (!hoursLifted.ok) {
      throw new Error(hoursLifted.code);
    }
    const hours = hoursLifted.ir;
    const lowered = [cedarLowering, databaseLowering, networkLowering, dataFlowLowering].map(
      (lowering) => lowering.lower(hours),
    );
    const [hc, hd, hn, hf] = lowered;
    if (!hc?.ok || !hd?.ok || !hn?.ok || !hf?.ok) {
      throw new Error("lowering failed");
    }
    const hoursReport = crossLayerCheck(hours, {
      cedar: hc.output,
      database: hd.output,
      network: { ...(hn.output as NetworkPolicySpec), restrictions: [] },
      dataFlow: hf.output,
    });
    expect(codes(hoursReport)).toEqual([
      "network_egress_too_broad/egress_not_admissible",
      "network_egress_too_broad/restriction_missing",
    ]);
  });
});

describe("crossLayerCheck: data-flow sinks not restricted", () => {
  it("allow by default, an untracked label, data in the audit log", () => {
    expect(
      codes(checkFlow({ ...dataFlow, defaultAction: "allow" } as unknown as DataFlowPolicySpec)),
    ).toEqual(["dataflow_sink_not_restricted/default_allow"]);
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          labels: dataFlow.labels.filter((label) => label !== "banking_secrecy"),
        }),
      ),
    ).toEqual(["dataflow_sink_not_restricted/label_untracked"]);
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          sinks: dataFlow.sinks.map((entry) =>
            entry.sink === "audit_log" ? { ...entry, contents: "data" as const } : entry,
          ),
        }),
      ),
    ).toEqual(["dataflow_sink_not_restricted/audit_contents", "layer_drift/sinks_mismatch"]);
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          flows: [
            ...dataFlow.flows,
            { label: "pii", sink: "audit_log", via: DOSSIER, sources: [ALLOW] },
          ],
        }),
      ),
    ).toEqual(["dataflow_sink_not_restricted/audit_flow"]);
  });

  it("a flow into a destination the tool does not have, or into a tool no rule can allow", () => {
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          flows: [
            ...dataFlow.flows,
            { label: "pii", sink: "external_network", via: DOSSIER, sources: [ALLOW] },
          ],
        }),
      ),
    ).toEqual(["dataflow_sink_not_restricted/flow_not_admissible"]);
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          flows: [
            ...dataFlow.flows,
            {
              label: "pii",
              sink: "other_tool",
              via: { kind: "tool", tool: "transfer-funds" },
              sources: [],
            },
          ],
        }),
      ),
    ).toEqual(["dataflow_sink_not_restricted/flow_not_admissible"]);
  });
});

describe("crossLayerCheck: coverage, drift and unknown references in the new layers", () => {
  it("coverage gaps: a permit the IR calls for is missing; a sanctioned flow is missing", () => {
    const report = checkNet({ ...network, permits: [] });
    expect(codes(report)).toEqual(["coverage_gap/egress_missing", "coverage_gap/egress_missing"]);
    expect(report.findings.every((finding) => finding.layer === "network")).toBe(true);
    const flows = checkFlow({ ...dataFlow, flows: dataFlow.flows.slice(1) });
    expect(codes(flows)).toEqual(["coverage_gap/flow_missing"]);
    expect(flows.findings[0]?.ruleIds).toEqual([ALLOW]);
  });

  it("drift: an extra restriction, a withheld list or sink catalogue that differs, odd sources", () => {
    const extra = checkNet({
      ...network,
      restrictions: [
        ...network.restrictions,
        { tool: "credit-dossier-read", rule: ALLOW, sources: [ALLOW] },
      ],
    });
    // A restriction on the allow closes exactly what the permit opens: drift plus a gap.
    expect(codes(extra)).toEqual(["coverage_gap/egress_missing", "layer_drift/extra_restriction"]);
    expect(codes(checkNet({ ...network, withheld: [] }))).toEqual([
      "layer_drift/withheld_mismatch",
    ]);
    expect(codes(checkFlow({ ...dataFlow, sinks: dataFlow.sinks.slice(1) }))).toEqual([
      "layer_drift/sinks_mismatch",
    ]);
    const [first, ...rest] = dataFlow.flows;
    if (first === undefined) {
      throw new Error("no flows");
    }
    expect(codes(checkFlow({ ...dataFlow, flows: [{ ...first, sources: [] }, ...rest] }))).toEqual([
      "layer_drift/sources_mismatch",
    ]);
  });

  it("unknown references: tools, endpoints, rules, labels and sources outside the IR", () => {
    expect(codes(checkNet({ ...network, permits: [{ ...PERMIT, tool: "wire-out" }] }))).toEqual([
      "coverage_gap/egress_missing",
      "coverage_gap/egress_missing",
      "unknown_reference/tool",
    ]);
    expect(codes(checkNet({ ...network, permits: [{ ...PERMIT, endpoint: "bureau" }] }))).toContain(
      "unknown_reference/endpoint",
    );
    expect(
      codes(checkNet({ ...network, permits: [{ ...PERMIT, rule: "ir-" + "0".repeat(32) }] })),
    ).toContain("unknown_reference/rule");
    expect(
      codes(
        checkNet({
          ...network,
          restrictions: [{ tool: "wire-out", rule: TOOL_DENY, sources: [] }],
        }),
      ),
    ).toContain("unknown_reference/tool");
    expect(
      codes(checkNet({ ...network, permits: [{ ...PERMIT, sources: ["ir-" + "f".repeat(32)] }] })),
    ).toEqual(["unknown_reference/source"]);
    const [first, ...rest] = dataFlow.flows;
    if (first === undefined) {
      throw new Error("no flows");
    }
    const foreign = "top_secret" as unknown as DataClassId;
    expect(
      codes(checkFlow({ ...dataFlow, flows: [{ ...first, label: foreign }, ...rest] })),
    ).toEqual(["coverage_gap/flow_missing", "unknown_reference/label"]);
    expect(
      codes(
        checkFlow({
          ...dataFlow,
          flows: [{ ...first, via: { kind: "tool", tool: "wire-out" } }, ...rest],
        }),
      ),
    ).toEqual(["coverage_gap/flow_missing", "unknown_reference/tool"]);
    expect(codes(checkFlow({ ...dataFlow, labels: [...dataFlow.labels, foreign] }))).toEqual([
      "unknown_reference/label",
    ]);
    const text = JSON.stringify(
      checkNet({ ...network, permits: [{ ...PERMIT, tool: "wire-out" }] }).findings,
    );
    for (const literal of ["wire-out", "core-banking", "credit-dossier-read", "banking_secrecy"]) {
      expect(text).not.toContain(literal);
    }
  });
});

describe("crossLayerCheck: four layers", () => {
  it("reports enforcement per layer and requires every layer", () => {
    const report = crossLayerCheck(ir, { cedar, database, network, dataFlow });
    expect(report.enforcement).toEqual([
      { ruleId: TOOL_DENY, cedar: "full", database: "full", network: "full", dataFlow: "full" },
      { ruleId: ALLOW, cedar: "full", database: "full", network: "full", dataFlow: "full" },
      {
        ruleId: DATA_DENY,
        cedar: "full",
        database: "full",
        network: "not_applicable",
        dataFlow: "full",
      },
    ]);
    const twoLayers = crossLayerCheck(ir, { cedar, database });
    expect(twoLayers.findings).toEqual([
      {
        code: "check_error",
        layer: "network",
        ruleIds: [],
        path: "network",
        detail: "invalid_layer",
      },
    ]);
    const noFlow = crossLayerCheck(ir, { cedar, database, network });
    expect(noFlow.findings[0]?.layer).toBe("dataflow");
    const badVersion = crossLayerCheck(ir, {
      cedar,
      database,
      network: { ...network, version: "net-v0" },
      dataFlow,
    });
    expect(badVersion.findings[0]?.layer).toBe("network");
  });

  it("does not depend on the order of the new layers' elements, and a clean tool may egress", () => {
    expect(
      crossLayerCheck(ir, {
        cedar,
        database,
        network: {
          ...network,
          permits: [...network.permits].reverse(),
          restrictions: [...network.restrictions].reverse(),
          withheld: [...network.withheld].reverse(),
        },
        dataFlow: {
          ...dataFlow,
          labels: [...dataFlow.labels].reverse(),
          sinks: [...dataFlow.sinks].reverse(),
          flows: [...dataFlow.flows].reverse(),
        },
      }).consistent,
    ).toBe(true);
    const lifted = liftToIR(RATES_PROPOSAL, RATES_VOCABULARY);
    if (!lifted.ok) {
      throw new Error(lifted.code);
    }
    const lowered = {
      cedar: cedarLowering.lower(lifted.ir),
      database: databaseLowering.lower(lifted.ir),
      network: networkLowering.lower(lifted.ir),
      dataFlow: dataFlowLowering.lower(lifted.ir),
    };
    if (!lowered.cedar.ok || !lowered.database.ok || !lowered.network.ok || !lowered.dataFlow.ok) {
      throw new Error("lowering failed");
    }
    const report = crossLayerCheck(lifted.ir, {
      cedar: lowered.cedar.output,
      database: lowered.database.output,
      network: lowered.network.output,
      dataFlow: lowered.dataFlow.output,
    });
    expect(report.consistent).toBe(true);
    expect(report.fullyEnforced).toBe(true);
    expect(lowered.network.output.permits.some((permit) => permit.zone === "external")).toBe(true);
    expect(lowered.dataFlow.output.flows.some((flow) => flow.sink === "external_network")).toBe(
      true,
    );
  });
});
