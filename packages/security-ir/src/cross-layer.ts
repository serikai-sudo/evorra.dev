import { z } from "zod";

import {
  canonicalJson,
  compareCodeUnits,
  isSafeText,
  snapshotPlain,
  sortedUniqueCanonical,
  sortedUniqueText,
} from "./canonical";
import { cedarLowering } from "./lower-cedar";
import {
  ANY_AGENT_ROLE,
  canonicalPredicate,
  COLUMN_COMMANDS,
  columnForbids,
  databaseEnforcement,
  databaseLowering,
  MAX_IDENTIFIER_BYTES,
  PUBLIC,
} from "./lower-database";
import type {
  CedarBundle,
  ConsistencyCode,
  ConsistencyFinding,
  ConsistencyReport,
  DatabasePolicySpec,
  DatasetDecl,
  DbCommand,
  DbGrant,
  DbPredicate,
  DbPrivilege,
  DbRevoke,
  DbRowPolicy,
  LayerName,
  LoweringTrace,
  SecurityPolicyIR,
} from "./types";
import { validateIR } from "./validate";

/**
 * Cross-layer consistency. Every layer is checked against the projection of the same IR (the
 * layers are therefore consistent with each other by transitivity), and every deviation is
 * classified by its security effect. Database invariants that make every IR unenforceable
 * (superuser, BYPASSRLS, TRUNCATE, table-wide grants, unforced RLS, ...) are checked on every
 * element, whether or not the IR mentions it. Never throws: each failure is `check_error`.
 */

// --- Input schemas ----------------------------------------------------------------------------

const text = z
  .string()
  .min(1)
  .max(256)
  .refine((value) => isSafeText(value, false));
const fact = z.enum(["actor.id", "actor.branch", "actor.roles", "request.hour"]);
const privilege = z.enum([
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
  "TRUNCATE",
  "REFERENCES",
  "TRIGGER",
  "MAINTAIN",
]);
const command = z.enum(["SELECT", "INSERT", "UPDATE", "DELETE"]);
const list = <Item extends z.ZodType>(item: Item, max: number) => z.array(item).max(max);

const predicateSchema: z.ZodType<DbPredicate> = z.lazy(() =>
  z.discriminatedUnion("op", [
    z.strictObject({ op: z.literal("and"), args: list(predicateSchema, 64) }),
    z.strictObject({ op: z.literal("or"), args: list(predicateSchema, 64) }),
    z.strictObject({ op: z.literal("not"), arg: predicateSchema }),
    z.strictObject({ op: z.literal("true") }),
    z.strictObject({ op: z.literal("false") }),
    z.strictObject({ op: z.literal("column_in"), column: text, values: list(text, 256) }),
    z.strictObject({ op: z.literal("column_eq_fact"), column: text, fact }),
    z.strictObject({ op: z.literal("fact_present"), fact }),
    z.strictObject({ op: z.literal("fact_contains_all"), fact, values: list(text, 256) }),
    z.strictObject({
      op: z.literal("fact_int_range"),
      fact,
      from: z.int().min(0).max(24),
      to: z.int().min(0).max(24),
    }),
  ]),
);

const databaseSchema = z.strictObject({
  version: z.literal("db-v1"),
  sessionFacts: list(
    z.strictObject({ fact, setting: text, type: z.enum(["text", "text[]", "int"]) }),
    16,
  ),
  roles: list(
    z.strictObject({
      id: text,
      agentLabels: list(text, 64),
      login: z.boolean(),
      superuser: z.boolean(),
      bypassRowLevelSecurity: z.boolean(),
      createRole: z.boolean(),
      createDatabase: z.boolean(),
      replication: z.boolean(),
      memberOf: list(text, 64),
    }),
    1_024,
  ),
  tables: list(
    z.strictObject({
      name: text,
      dataClassColumn: text,
      branchColumn: text.exactOptional(),
      rowLevelSecurity: z.strictObject({ enabled: z.boolean(), forced: z.boolean() }),
      owner: text.exactOptional(),
    }),
    1_024,
  ),
  grants: list(
    z.strictObject({
      grantee: text,
      table: text,
      privilege,
      columns: list(text, 1_024).exactOptional(),
      withGrantOption: z.boolean(),
      sources: list(text, 256),
    }),
    4_096,
  ),
  rowPolicies: list(
    z.strictObject({
      table: text,
      command,
      mode: z.enum(["permissive", "restrictive"]),
      appliesTo: text,
      using: predicateSchema.exactOptional(),
      withCheck: predicateSchema.exactOptional(),
      sources: list(text, 256),
    }),
    4_096,
  ),
  revokes: list(
    z.strictObject({
      from: text,
      table: text,
      privileges: z.union([z.literal("ALL"), list(privilege, 8)]),
      columns: list(text, 1_024).exactOptional(),
      sources: list(text, 256),
    }),
    4_096,
  ),
}) satisfies z.ZodType<DatabasePolicySpec>;

const layersSchema = z.strictObject({
  cedar: z.strictObject({
    policies: z.record(z.string().min(1).max(128), z.string().max(65_536)),
    schema: z.string().max(1_048_576),
  }),
  database: databaseSchema,
});

// --- Findings ---------------------------------------------------------------------------------

type Collector = (
  code: ConsistencyCode,
  layer: LayerName | "ir",
  path: string,
  detail: string,
  ruleIds?: Iterable<string>,
) => void;

function collector(knownRules: ReadonlySet<string>): {
  readonly add: Collector;
  readonly findings: () => ConsistencyFinding[];
} {
  const found: ConsistencyFinding[] = [];
  return {
    add: (code, layer, path, detail, ruleIds = []) => {
      found.push({
        code,
        layer,
        path,
        detail,
        ruleIds: sortedUniqueText([...ruleIds].filter((id) => knownRules.has(id))),
      });
    },
    findings: () => sortedUniqueCanonical(found),
  };
}

// --- Cedar ------------------------------------------------------------------------------------

const KNOWN_ACTIONS: ReadonlySet<string> = new Set(["invokeTool", "readData", "writeData"]);

/**
 * Cedar text without its `//` comments and string literals, for lexical classification. One
 * pass, in Cedar's lexing order: a quote inside a comment opens no string, and a `//` inside a
 * string opens no comment.
 */
function stripLiteralsAndComments(policy: string): string {
  let out = "";
  let index = 0;
  while (index < policy.length) {
    const char = policy.charAt(index);
    if (char === "/" && policy.charAt(index + 1) === "/") {
      while (index < policy.length && policy.charAt(index) !== "\n") {
        index += 1;
      }
      continue;
    }
    if (char === '"') {
      index += 1;
      while (index < policy.length && policy.charAt(index) !== '"') {
        index += policy.charAt(index) === "\\" ? 2 : 1;
      }
      index += 1;
      out += '""';
      continue;
    }
    out += char;
    index += 1;
  }
  return out;
}

function unescapeCedar(value: string): string {
  return value.replaceAll(/\\(.)/g, "$1");
}

/** Entity references and labels a Cedar text names; a lexical scan of string literals. */
function cedarReferences(policy: string): {
  readonly tools: string[];
  readonly actions: string[];
  readonly labels: string[];
} {
  const literal = String.raw`"((?:[^"\\]|\\.)*)"`;
  const collect = (pattern: RegExp): string[] =>
    [...policy.matchAll(pattern)].map((match) => unescapeCedar(match[1] ?? ""));
  return {
    tools: collect(new RegExp(String.raw`\bTool::${literal}`, "g")),
    actions: collect(new RegExp(String.raw`\bAction::${literal}`, "g")),
    labels: collect(new RegExp(String.raw`principal\.labels\.contains\(${literal}\)`, "g")),
  };
}

function checkCedar(
  ir: SecurityPolicyIR,
  expected: CedarBundle,
  trace: LoweringTrace,
  actual: CedarBundle,
  add: Collector,
): void {
  if (actual.schema !== expected.schema) {
    add("layer_drift", "cedar", "cedar.schema", "schema_mismatch");
  }
  const rulesByPolicy = new Map<string, string[]>();
  for (const { ruleId, artifacts } of trace) {
    for (const artifact of artifacts) {
      rulesByPolicy.set(artifact, [...(rulesByPolicy.get(artifact) ?? []), ruleId]);
    }
  }
  const actualByText = new Map<string, string>();
  const actualEntries = Object.entries(actual.policies).sort(([left], [right]) =>
    compareCodeUnits(left, right),
  );
  for (const [id, policy] of actualEntries) {
    actualByText.set(policy, id);
  }
  const expectedTexts = new Set(Object.values(expected.policies));
  for (const [id, policy] of Object.entries(expected.policies)) {
    const actualId = actualByText.get(policy);
    const rules = rulesByPolicy.get(id) ?? [];
    if (actualId === undefined) {
      const code = id.startsWith("permit-") ? "coverage_gap" : "forbid_not_enforced_at_cedar";
      add(code, "cedar", `cedar.policies.${id}`, "policy_missing", rules);
    } else if (actualId !== id) {
      add("layer_drift", "cedar", `cedar.policies.${id}`, "policy_id_mismatch", rules);
    }
  }
  const tools = new Set(
    ir.resources.filter((resource) => resource.kind === "tool").map((tool) => tool.id),
  );
  const labels = new Set(
    ir.subjects.filter((subject) => subject.kind === "agent_label").map((subject) => subject.id),
  );
  actualEntries.forEach(([, policy], index) => {
    if (expectedTexts.has(policy)) {
      return;
    }
    const path = `cedar.policies[${String(index)}]`;
    // Judged on code only (string literals and comments removed). Anything that is not plainly
    // a single forbid may grant something: classified as an excessive permit, fail closed.
    const code = stripLiteralsAndComments(policy);
    const grants = /\bpermit\b/.test(code);
    const singleForbid = /^\s*forbid\b/.test(code) && !/;\s*\S/.test(code);
    if (grants || !singleForbid) {
      add(
        "excessive_cedar_permit",
        "cedar",
        path,
        grants ? "unexpected_permit" : "unparsed_policy",
      );
    } else {
      add("layer_drift", "cedar", path, "unexpected_forbid");
    }
    const references = cedarReferences(policy);
    if (references.tools.some((tool) => !tools.has(tool))) {
      add("unknown_reference", "cedar", path, "unknown_tool");
    }
    if (references.actions.some((action) => !KNOWN_ACTIONS.has(action))) {
      add("unknown_reference", "cedar", path, "unknown_action");
    }
    if (references.labels.some((label) => !labels.has(label))) {
      add("unknown_reference", "cedar", path, "unknown_label");
    }
  });
}

// --- Database ---------------------------------------------------------------------------------

const NEVER_PERMITTED: ReadonlySet<DbPrivilege> = new Set([
  "TRUNCATE",
  "REFERENCES",
  "TRIGGER",
  "MAINTAIN",
]);

const ROLE_FLAGS = [
  ["superuser", "superuser"],
  ["bypassRowLevelSecurity", "bypass_rls"],
  ["createRole", "create_role"],
  ["createDatabase", "create_database"],
  ["replication", "replication"],
  ["login", "login"],
] as const;

function toColumnCommand(privilege: DbPrivilege): DbCommand | undefined {
  return privilege === "SELECT" || privilege === "INSERT" || privilege === "UPDATE"
    ? privilege
    : undefined;
}

function grantKey(grant: Pick<DbGrant, "grantee" | "table" | "privilege">): string {
  return canonicalJson([grant.grantee, grant.table, grant.privilege]);
}

function policyKey(policy: DbRowPolicy): string {
  return canonicalJson({
    table: policy.table,
    command: policy.command,
    mode: policy.mode,
    appliesTo: policy.appliesTo,
    using: policy.using === undefined ? undefined : canonicalPredicate(policy.using),
    withCheck: policy.withCheck === undefined ? undefined : canonicalPredicate(policy.withCheck),
  });
}

function revokeKey(revoke: DbRevoke): string {
  return canonicalJson({
    from: revoke.from,
    table: revoke.table,
    privileges:
      revoke.privileges === "ALL" ? "ALL" : [...new Set(revoke.privileges)].sort(compareCodeUnits),
    columns: revoke.columns === undefined ? undefined : sortedUniqueText(revoke.columns),
  });
}

type PredicateIssue = "unknown_column" | "unknown_data_class" | "unknown_branch";

function predicateIssues(
  predicate: DbPredicate,
  dataset: DatasetDecl,
  classes: ReadonlySet<string>,
  branches: ReadonlySet<string>,
): PredicateIssue[] {
  const columns = new Set(dataset.columns.map((column) => column.name));
  switch (predicate.op) {
    case "and":
    case "or":
      return predicate.args.flatMap((arg) => predicateIssues(arg, dataset, classes, branches));
    case "not":
      return predicateIssues(predicate.arg, dataset, classes, branches);
    case "column_in": {
      if (!columns.has(predicate.column)) {
        return ["unknown_column"];
      }
      if (predicate.column === dataset.dataClassColumn) {
        return predicate.values.every((value) => classes.has(value)) ? [] : ["unknown_data_class"];
      }
      if (predicate.column === dataset.branchColumn) {
        return predicate.values.every((value) => branches.has(value)) ? [] : ["unknown_branch"];
      }
      return [];
    }
    case "column_eq_fact":
      return columns.has(predicate.column) ? [] : ["unknown_column"];
    default:
      return [];
  }
}

/** Location of an element the layer lacks: its index in the IR's projection. */
function missing(collection: string, index: number): string {
  return `database.expected.${collection}[${String(index)}]`;
}

function checkDatabase(
  ir: SecurityPolicyIR,
  expected: DatabasePolicySpec,
  actual: DatabasePolicySpec,
  add: Collector,
): void {
  const datasets = new Map(
    ir.resources
      .filter((resource): resource is DatasetDecl => resource.kind === "dataset")
      .map((dataset) => [dataset.id, dataset]),
  );
  const labels = new Set(
    ir.subjects.filter((subject) => subject.kind === "agent_label").map((subject) => subject.id),
  );
  const classes = new Set<string>(ir.dataClasses.map((entry) => entry.id));
  const branches = new Set(ir.branches.map((entry) => entry.id));
  const irRules = new Set(ir.rules.map((rule) => rule.id));
  const actualSpec: DatabasePolicySpec = {
    ...actual,
    roles: sortedUniqueCanonical(actual.roles),
    tables: sortedUniqueCanonical(actual.tables),
    grants: sortedUniqueCanonical(actual.grants),
    rowPolicies: sortedUniqueCanonical(actual.rowPolicies),
    revokes: sortedUniqueCanonical(actual.revokes),
  };

  // Denies that protect each table (their restrictive policies), for RLS findings.
  const denySources = new Map<string, Set<string>>();
  for (const policy of expected.rowPolicies) {
    if (policy.mode === "restrictive") {
      const known = denySources.get(policy.table) ?? new Set<string>();
      policy.sources.forEach((source) => known.add(source));
      denySources.set(policy.table, known);
    }
  }

  // Sessions and roles.
  if (
    canonicalJson(sortedUniqueCanonical(actual.sessionFacts)) !==
    canonicalJson(expected.sessionFacts)
  ) {
    add("layer_drift", "database", "database.sessionFacts", "session_facts_mismatch");
  }
  const expectedRoles = new Map(expected.roles.map((role) => [role.id, role]));
  const actualRoleIds = new Set(actualSpec.roles.map((role) => role.id));
  actualSpec.roles.forEach((role, index) => {
    const path = `database.roles[${String(index)}]`;
    for (const [flag, detail] of ROLE_FLAGS) {
      if (role[flag]) {
        add("excessive_db_privilege", "database", path, detail);
      }
    }
    if (role.memberOf.length > 0) {
      add("excessive_db_privilege", "database", path, "role_membership");
    }
    if (new TextEncoder().encode(role.id).length > MAX_IDENTIFIER_BYTES) {
      // Postgres truncates the name: two roles could collapse into one and merge privileges.
      add("excessive_db_privilege", "database", path, "identifier_too_long");
    }
    if (role.agentLabels.some((label) => !labels.has(label))) {
      add("unknown_reference", "database", path, "unknown_label");
      return;
    }
    const twin = expectedRoles.get(role.id);
    if (twin === undefined) {
      add("layer_drift", "database", path, "unexpected_role");
    } else if (
      canonicalJson(sortedUniqueText(role.agentLabels)) !== canonicalJson(twin.agentLabels)
    ) {
      add("layer_drift", "database", path, "role_labels_mismatch");
    }
  });
  expected.roles.forEach((role, index) => {
    if (!actualRoleIds.has(role.id)) {
      add("layer_drift", "database", missing("roles", index), "role_missing");
    }
  });
  const isAgentRole = (id: string): boolean =>
    actualRoleIds.has(id) ||
    expectedRoles.has(id) ||
    id === ANY_AGENT_ROLE ||
    id.startsWith("agents:");

  // Tables and row-level security.
  const actualTables = new Map(actualSpec.tables.map((table) => [table.name, table]));
  actualSpec.tables.forEach((table, index) => {
    const path = `database.tables[${String(index)}]`;
    const dataset = datasets.get(table.name);
    if (dataset === undefined) {
      add("unknown_reference", "database", path, "unknown_table");
      return;
    }
    if (!table.rowLevelSecurity.enabled) {
      add("excessive_db_privilege", "database", path, "rls_disabled");
      const sources = denySources.get(table.name);
      if (sources !== undefined) {
        add("forbid_not_enforced_at_db", "database", path, "rls_disabled", sources);
      }
    } else if (!table.rowLevelSecurity.forced) {
      add("excessive_db_privilege", "database", path, "rls_not_forced");
    }
    if (table.owner !== undefined && isAgentRole(table.owner)) {
      add("excessive_db_privilege", "database", path, "owner_is_agent_role");
    }
    if (
      table.dataClassColumn !== dataset.dataClassColumn ||
      table.branchColumn !== dataset.branchColumn
    ) {
      add("layer_drift", "database", path, "table_columns_mismatch");
    }
  });
  expected.tables.forEach((table, index) => {
    if (!actualTables.has(table.name)) {
      const path = missing("tables", index);
      add("excessive_db_privilege", "database", path, "table_unmanaged");
      const sources = denySources.get(table.name);
      if (sources !== undefined) {
        add("forbid_not_enforced_at_db", "database", path, "rls_disabled", sources);
      }
    }
  });

  // Grants.
  const forbids = columnForbids(ir);
  const forbiddenColumns = (table: string, privilege: DbPrivilege): Map<string, Set<string>> => {
    const dataset = datasets.get(table);
    const columnCommand = toColumnCommand(privilege);
    const entry = columnCommand === undefined ? undefined : forbids.get(table)?.get(columnCommand);
    const result = new Map<string, Set<string>>();
    if (dataset === undefined || entry === undefined) {
      return result;
    }
    for (const column of dataset.columns) {
      if (column.dataClass !== undefined && entry.classes.has(column.dataClass)) {
        result.set(column.name, entry.sources);
      }
    }
    return result;
  };
  const expectedGrants = new Map(expected.grants.map((grant) => [grantKey(grant), grant]));
  const grantedColumns = new Map<string, Set<string>>();
  actualSpec.grants.forEach((grant, index) => {
    const path = `database.grants[${String(index)}]`;
    const sources = grant.sources.filter((source) => irRules.has(source));
    if (grant.grantee === PUBLIC) {
      add("excessive_db_privilege", "database", path, "grant_to_public", sources);
    } else if (!actualRoleIds.has(grant.grantee) && !expectedRoles.has(grant.grantee)) {
      add("unknown_reference", "database", path, "unknown_grantee", sources);
    }
    if (grant.withGrantOption) {
      add("excessive_db_privilege", "database", path, "grant_option", sources);
    }
    const dataset = datasets.get(grant.table);
    if (dataset === undefined) {
      add("unknown_reference", "database", path, "unknown_table", sources);
      return;
    }
    const allColumns = dataset.columns.map((column) => column.name);
    if (grant.columns?.some((column) => !allColumns.includes(column)) === true) {
      add("unknown_reference", "database", path, "unknown_column", sources);
    }
    if (NEVER_PERMITTED.has(grant.privilege)) {
      add("excessive_db_privilege", "database", path, "privilege_not_permitted", sources);
      return;
    }
    const tableWide = COLUMN_COMMANDS.has(grant.privilege) && grant.columns === undefined;
    if (tableWide) {
      add("excessive_db_privilege", "database", path, "table_wide_grant", sources);
    }
    const twin = expectedGrants.get(grantKey(grant));
    if (twin === undefined) {
      if (grant.grantee !== PUBLIC) {
        add("excessive_db_privilege", "database", path, "privilege_not_permitted", sources);
      }
      return;
    }
    const granted = COLUMN_COMMANDS.has(grant.privilege) ? (grant.columns ?? allColumns) : [];
    const known = grantedColumns.get(grantKey(grant)) ?? new Set<string>();
    granted.forEach((column) => known.add(column));
    grantedColumns.set(grantKey(grant), known);
    const permitted = new Set(twin.columns ?? []);
    const forbidden = forbiddenColumns(grant.table, grant.privilege);
    for (const column of granted) {
      if (permitted.has(column)) {
        continue;
      }
      const forbidSources = forbidden.get(column);
      if (forbidSources !== undefined) {
        add(
          "forbid_not_enforced_at_db",
          "database",
          path,
          "forbidden_column_granted",
          forbidSources,
        );
      } else if (allColumns.includes(column)) {
        add("excessive_db_privilege", "database", path, "columns_not_permitted", twin.sources);
      }
    }
  });
  expected.grants.forEach((grant, index) => {
    const granted = grantedColumns.get(grantKey(grant));
    const path = missing("grants", index);
    if (granted === undefined) {
      add("coverage_gap", "database", path, "grant_missing", grant.sources);
    } else if ((grant.columns ?? []).some((column) => !granted.has(column))) {
      add("coverage_gap", "database", path, "columns_missing", grant.sources);
    }
  });

  // Row-level security policies.
  const expectedPolicies = new Map(
    expected.rowPolicies.map((policy) => [policyKey(policy), policy]),
  );
  const actualPolicyKeys = new Set<string>();
  actualSpec.rowPolicies.forEach((policy, index) => {
    const path = `database.rowPolicies[${String(index)}]`;
    const sources = policy.sources.filter((source) => irRules.has(source));
    const dataset = datasets.get(policy.table);
    if (dataset === undefined) {
      add("unknown_reference", "database", path, "unknown_table", sources);
      return;
    }
    if (
      policy.appliesTo !== PUBLIC &&
      !actualRoleIds.has(policy.appliesTo) &&
      !expectedRoles.has(policy.appliesTo)
    ) {
      add("unknown_reference", "database", path, "unknown_role", sources);
    }
    for (const predicate of [policy.using, policy.withCheck]) {
      if (predicate !== undefined) {
        for (const issue of new Set(predicateIssues(predicate, dataset, classes, branches))) {
          add("unknown_reference", "database", path, issue, sources);
        }
      }
    }
    const key = policyKey(policy);
    actualPolicyKeys.add(key);
    if (expectedPolicies.has(key)) {
      return;
    }
    if (policy.mode === "permissive") {
      add("excessive_db_privilege", "database", path, "permissive_policy_not_permitted", sources);
    } else {
      add("layer_drift", "database", path, "unexpected_restrictive_policy", sources);
    }
  });
  expected.rowPolicies.forEach((policy, index) => {
    if (actualPolicyKeys.has(policyKey(policy))) {
      return;
    }
    const path = missing("rowPolicies", index);
    if (policy.mode === "permissive") {
      add("coverage_gap", "database", path, "policy_missing", policy.sources);
    } else {
      add("forbid_not_enforced_at_db", "database", path, "policy_missing", policy.sources);
    }
  });

  // Revokes.
  const expectedRevokes = new Map(expected.revokes.map((revoke) => [revokeKey(revoke), revoke]));
  const actualRevokeKeys = new Set(actualSpec.revokes.map(revokeKey));
  actualSpec.revokes.forEach((revoke, index) => {
    const path = `database.revokes[${String(index)}]`;
    const dataset = datasets.get(revoke.table);
    if (dataset === undefined) {
      add("unknown_reference", "database", path, "unknown_table");
    } else if (
      revoke.columns?.some((column) => !dataset.columns.some((known) => known.name === column)) ===
      true
    ) {
      add("unknown_reference", "database", path, "unknown_column");
    }
    if (!expectedRevokes.has(revokeKey(revoke))) {
      add("layer_drift", "database", path, "unexpected_revoke");
    }
  });
  expected.revokes.forEach((revoke, index) => {
    if (actualRevokeKeys.has(revokeKey(revoke))) {
      return;
    }
    const path = missing("revokes", index);
    if (revoke.privileges === "ALL") {
      add("excessive_db_privilege", "database", path, "public_not_revoked");
    } else {
      add("forbid_not_enforced_at_db", "database", path, "revoke_missing", revoke.sources);
    }
  });
}

// --- Entry point ------------------------------------------------------------------------------

function failed(detail: string, layer: LayerName | "ir"): ConsistencyReport {
  return {
    consistent: false,
    fullyEnforced: false,
    findings: [{ code: "check_error", layer, ruleIds: [], path: layer, detail }],
    enforcement: [],
  };
}

/** Is each layer exactly the IR's projection onto it? Never throws. */
export function crossLayerCheck(ir: unknown, layers: unknown): ConsistencyReport {
  try {
    const validated = validateIR(ir);
    if (!validated.ok) {
      return failed("invalid_ir", "ir");
    }
    const snapshot = snapshotPlain(layers);
    if (!snapshot.ok) {
      return failed("invalid_layers", "ir");
    }
    const parsed = layersSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      const layer = parsed.error.issues[0]?.path[0] === "cedar" ? "cedar" : "database";
      return failed("invalid_layer", layer);
    }
    const model = validated.ir;
    const cedar = cedarLowering.lower(model);
    if (!cedar.ok) {
      return failed(cedar.code, "cedar");
    }
    const database = databaseLowering.lower(model);
    if (!database.ok) {
      return failed(database.code, "database");
    }
    const { add, findings } = collector(new Set(model.rules.map((rule) => rule.id)));
    checkCedar(model, cedar.output, cedar.trace, parsed.data.cedar, add);
    checkDatabase(model, database.output, parsed.data.database, add);
    const result = findings();
    const enforcement = model.rules.map((rule) => ({
      ruleId: rule.id,
      cedar: "full" as const,
      database: databaseEnforcement(rule, model),
    }));
    return {
      consistent: result.length === 0,
      fullyEnforced:
        result.length === 0 &&
        enforcement.every(
          (entry) => entry.database === "full" || entry.database === "not_applicable",
        ),
      findings: result,
      enforcement,
    };
  } catch {
    return failed("check_failed", "ir");
  }
}
