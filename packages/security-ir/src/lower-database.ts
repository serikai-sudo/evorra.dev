import {
  canonicalJson,
  compareCodeUnits,
  deepFreeze,
  sortedUniqueCanonical,
  sortedUniqueText,
} from "./canonical";
import type {
  Condition,
  DatabaseEnforcement,
  DatabasePolicySpec,
  DataClassId,
  DatasetDecl,
  DbCommand,
  DbGrant,
  DbPredicate,
  DbPrivilege,
  DbRevoke,
  DbRole,
  DbRowPolicy,
  IRRule,
  Lowering,
  LoweringResult,
  SecurityPolicyIR,
  SessionFact,
} from "./types";
import { conjuncts, validateIR } from "./validate";

/**
 * IR → database policy spec (roles, grants, row-level security, revokes). A specification, not
 * SQL. Deny-by-default: every governed dataset has forced RLS and no PUBLIC privileges, a role
 * starts with nothing, and only IR allows add grants and permissive row policies.
 *
 * Fact bindings: actor.* and request.hour → session settings the PEP sets per transaction from
 * the trusted resolver; target.branch → the row's branch column; target.dataClass → the row's
 * class column and the columns' static classes; tool arguments → not visible. Facts a dataset
 * cannot see are projected soundly: allows over-approximate (the PEP in front is stricter),
 * denies under-approximate (the database never denies what Cedar allows).
 */

export const ANY_AGENT_ROLE = "agents:*";
export const PUBLIC = "PUBLIC";

const LABEL_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
/** Postgres truncates longer identifiers, which could merge two roles' privileges. */
export const MAX_IDENTIFIER_BYTES = 63;

export const SESSION_SETTINGS: Readonly<
  Record<SessionFact, { readonly setting: string; readonly type: "text" | "text[]" | "int" }>
> = {
  "actor.id": { setting: "mcpshield.actor_id", type: "text" },
  "actor.branch": { setting: "mcpshield.actor_branch", type: "text" },
  "actor.roles": { setting: "mcpshield.actor_roles", type: "text[]" },
  "request.hour": { setting: "mcpshield.request_hour", type: "int" },
};

/** Commands whose privileges can be restricted to columns. */
export const COLUMN_COMMANDS: ReadonlySet<DbPrivilege> = new Set(["SELECT", "INSERT", "UPDATE"]);

export function roleIdFor(labels: readonly string[]): string {
  return labels.length === 0 ? ANY_AGENT_ROLE : `agents:${sortedUniqueText(labels).join("+")}`;
}

// --- Predicates -------------------------------------------------------------------------------

const TRUE: DbPredicate = { op: "true" };
const FALSE: DbPredicate = { op: "false" };

function normalizeLeaf(predicate: DbPredicate): DbPredicate {
  switch (predicate.op) {
    case "column_in":
      return {
        op: "column_in",
        column: predicate.column,
        values: sortedUniqueText(predicate.values),
      };
    case "fact_contains_all":
      return {
        op: "fact_contains_all",
        fact: predicate.fact,
        values: sortedUniqueText(predicate.values),
      };
    default:
      return predicate;
  }
}

export function and(args: readonly DbPredicate[]): DbPredicate {
  const flat = args.flatMap((arg) => (arg.op === "and" ? arg.args : [arg]));
  if (flat.some((arg) => arg.op === "false")) {
    return FALSE;
  }
  const kept = sortedUniqueCanonical(flat.filter((arg) => arg.op !== "true").map(normalizeLeaf));
  const [only] = kept;
  if (kept.length === 0) {
    return TRUE;
  }
  return kept.length === 1 && only !== undefined ? only : { op: "and", args: kept };
}

export function or(args: readonly DbPredicate[]): DbPredicate {
  const flat = args.flatMap((arg) => (arg.op === "or" ? arg.args : [arg]));
  if (flat.some((arg) => arg.op === "true")) {
    return TRUE;
  }
  const kept = sortedUniqueCanonical(flat.filter((arg) => arg.op !== "false").map(normalizeLeaf));
  const [only] = kept;
  if (kept.length === 0) {
    return FALSE;
  }
  return kept.length === 1 && only !== undefined ? only : { op: "or", args: kept };
}

export function not(arg: DbPredicate): DbPredicate {
  switch (arg.op) {
    case "true":
      return FALSE;
    case "false":
      return TRUE;
    case "not":
      return arg.arg;
    default:
      return { op: "not", arg: normalizeLeaf(arg) };
  }
}

/** Canonical form of an arbitrary predicate (used to compare layers). */
export function canonicalPredicate(predicate: DbPredicate): DbPredicate {
  switch (predicate.op) {
    case "and":
      return and(predicate.args.map(canonicalPredicate));
    case "or":
      return or(predicate.args.map(canonicalPredicate));
    case "not":
      return not(canonicalPredicate(predicate.arg));
    default:
      return normalizeLeaf(predicate);
  }
}

type Projection = { readonly predicate: DbPredicate; readonly exact: boolean };
type Polarity = "over" | "under";

/**
 * The strongest sound database predicate for a condition. `over` (allows): never stricter than
 * the IR. `under` (denies): never broader than the IR. `not` flips the polarity.
 */
export function project(
  condition: Condition,
  dataset: DatasetDecl,
  polarity: Polarity,
): Projection {
  const invisible: Projection = { predicate: polarity === "over" ? TRUE : FALSE, exact: false };
  const visible = (predicate: DbPredicate): Projection => ({ predicate, exact: true });
  switch (condition.kind) {
    case "all_of":
    case "any_of": {
      const parts = condition.of.map((child) => project(child, dataset, polarity));
      const combine = condition.kind === "all_of" ? and : or;
      return {
        predicate: combine(parts.map((part) => part.predicate)),
        exact: parts.every((part) => part.exact),
      };
    }
    case "not": {
      const inner = project(condition.of, dataset, polarity === "over" ? "under" : "over");
      return { predicate: not(inner.predicate), exact: inner.exact };
    }
    case "acting_for_user":
      return visible({ op: "fact_present", fact: "actor.id" });
    case "actor_has_roles":
      return visible({ op: "fact_contains_all", fact: "actor.roles", values: condition.roles });
    case "target_branch_is_actor_branch":
      return dataset.branchColumn === undefined
        ? invisible
        : visible({ op: "column_eq_fact", column: dataset.branchColumn, fact: "actor.branch" });
    case "target_branch_in":
      return dataset.branchColumn === undefined
        ? invisible
        : visible({ op: "column_in", column: dataset.branchColumn, values: condition.branches });
    case "request_hour_in":
      return visible({
        op: "fact_int_range",
        fact: "request.hour",
        from: condition.from,
        to: condition.to,
      });
    case "target_data_class_in":
      return visible({
        op: "column_in",
        column: dataset.dataClassColumn,
        values: condition.classes,
      });
    case "argument":
      return invisible;
  }
}

// --- Accesses ---------------------------------------------------------------------------------

export type Access = {
  readonly dataset: DatasetDecl;
  readonly command: DbCommand;
  readonly columns: readonly string[];
};

function accessKey(access: Access): string {
  return `${access.dataset.id}\u0000${access.command}`;
}

/**
 * Derived facts of one IR, computed once: validated IRs are frozen, and every consumer of a
 * lowering or check holds the same object, so the index is shared through a WeakMap and the
 * work stays linear in the IR instead of quadratic in its rules.
 */
type AccessIndex = {
  readonly datasets: ReadonlyMap<string, DatasetDecl>;
  readonly accesses: Map<IRRule, readonly Access[]>;
  /** (dataset, command) reachable through a data-target allow: a channel no tool deny can see. */
  readonly dataAllowAccesses: Set<string>;
  /** (dataset, deny command) → the tools whose effects produce it. */
  readonly toolsByAccess: ReadonlyMap<string, ReadonlySet<string>>;
  mixed: Set<string> | undefined;
};

const INDEXES = new WeakMap<SecurityPolicyIR, AccessIndex>();

function indexOf(ir: SecurityPolicyIR): AccessIndex {
  const known = INDEXES.get(ir);
  if (known !== undefined) {
    return known;
  }
  const datasets = new Map<string, DatasetDecl>();
  const toolsByAccess = new Map<string, Set<string>>();
  for (const resource of ir.resources) {
    if (resource.kind === "dataset") {
      datasets.set(resource.id, resource);
      continue;
    }
    for (const effect of resource.effects) {
      for (const command of commandsFor(effect.operation, "deny")) {
        const key = `${effect.dataset}\u0000${command}`;
        const tools = toolsByAccess.get(key) ?? new Set<string>();
        tools.add(resource.id);
        toolsByAccess.set(key, tools);
      }
    }
  }
  const index: AccessIndex = {
    datasets,
    accesses: new Map(),
    dataAllowAccesses: new Set(),
    toolsByAccess,
    mixed: undefined,
  };
  INDEXES.set(ir, index);
  for (const rule of ir.rules) {
    if (rule.effect === "allow" && rule.target.kind === "data") {
      for (const access of accessesOf(rule, ir)) {
        index.dataAllowAccesses.add(accessKey(access));
      }
    }
  }
  return index;
}

/**
 * What a rule touches. Allows are narrow (write = INSERT + UPDATE); denies are broad
 * (write = INSERT + UPDATE + DELETE). DELETE is only ever granted for an explicit `delete`
 * effect; TRUNCATE never (it bypasses row-level security).
 */
export function accessesOf(rule: IRRule, ir: SecurityPolicyIR): readonly Access[] {
  const index = indexOf(ir);
  const cached = index.accesses.get(rule);
  if (cached !== undefined) {
    return cached;
  }
  const { datasets } = index;
  const writes: readonly DbCommand[] =
    rule.effect === "allow" ? ["INSERT", "UPDATE"] : ["INSERT", "UPDATE", "DELETE"];
  const raw: Access[] = [];
  const { target } = rule;
  if (target.kind === "data") {
    for (const dataset of datasets.values()) {
      const columns = dataset.columns.map((column) => column.name);
      for (const action of rule.actions) {
        const commands: readonly DbCommand[] = action === "read" ? ["SELECT"] : writes;
        raw.push(...commands.map((command) => ({ dataset, command, columns })));
      }
    }
  } else {
    const tools = ir.resources.filter(
      (resource) =>
        resource.kind === "tool" && (target.kind === "any_tool" || resource.id === target.tool),
    );
    for (const tool of tools) {
      if (tool.kind !== "tool") {
        continue;
      }
      for (const effect of tool.effects) {
        const dataset = datasets.get(effect.dataset);
        if (dataset === undefined) {
          continue;
        }
        const commands = commandsFor(effect.operation, rule.effect);
        raw.push(...commands.map((command) => ({ dataset, command, columns: effect.columns })));
      }
    }
  }
  const merged = new Map<string, Access>();
  for (const access of raw) {
    const key = `${access.dataset.id}\u0000${access.command}`;
    const known = merged.get(key);
    merged.set(key, {
      dataset: access.dataset,
      command: access.command,
      columns: sortedUniqueText([...(known?.columns ?? []), ...access.columns]),
    });
  }
  const result = [...merged.entries()]
    .sort(([left], [right]) => compareCodeUnits(left, right))
    .map(([, access]) => access);
  index.accesses.set(rule, result);
  return result;
}

/**
 * Whether the database can tell that an access to (dataset, command) came through the rule's
 * target. The database never sees the channel (which tool, or a direct data access). A rule
 * targeting data covers every channel to the dataset (the dataset is the target: stricter than
 * Cedar's invoke path, by design). A deny aimed at one tool, or at tools in general, is enforced
 * only where that is the sole channel; otherwise it would deny what the IR allows through another.
 */
export function channelExact(rule: IRRule, access: Access, ir: SecurityPolicyIR): boolean {
  const { target } = rule;
  if (target.kind === "data") {
    return true;
  }
  const index = indexOf(ir);
  const key = accessKey(access);
  if (index.dataAllowAccesses.has(key)) {
    return false;
  }
  if (target.kind === "any_tool") {
    return true;
  }
  const tools = index.toolsByAccess.get(key);
  return tools === undefined || [...tools].every((tool) => tool === target.tool);
}

function commandsFor(
  operation: DataEffectOperation,
  effect: IRRule["effect"],
): readonly DbCommand[] {
  switch (operation) {
    case "read":
      return ["SELECT"];
    case "write":
      return effect === "allow" ? ["INSERT", "UPDATE"] : ["INSERT", "UPDATE", "DELETE"];
    case "delete":
      return ["DELETE"];
  }
}

type DataEffectOperation = "read" | "write" | "delete";

function selectorPredicate(rule: IRRule, dataset: DatasetDecl): DbPredicate {
  return rule.target.kind === "data" && rule.target.dataClass !== undefined
    ? { op: "column_in", column: dataset.dataClassColumn, values: [rule.target.dataClass] }
    : TRUE;
}

/** The row predicate under which a rule applies on a dataset, projected by its effect. */
export function rulePredicate(rule: IRRule, dataset: DatasetDecl): Projection {
  const projected = project(rule.condition, dataset, rule.effect === "allow" ? "over" : "under");
  return {
    predicate: and([projected.predicate, selectorPredicate(rule, dataset)]),
    exact: projected.exact,
  };
}

/**
 * Data classes a deny forbids for EVERY agent unconditionally: no subject labels, target is
 * every tool or data, and the condition is exactly the class (or empty with a class selector).
 * Only these can be enforced column-wise: column grants add up across roles, so a column cannot
 * be withdrawn from some agents only.
 */
export function unconditionalClasses(rule: IRRule): readonly DataClassId[] {
  if (
    rule.effect !== "deny" ||
    rule.subject.agentLabels.length > 0 ||
    rule.target.kind === "tool"
  ) {
    return [];
  }
  const parts = rule.condition.kind === "all_of" ? rule.condition.of : [rule.condition];
  if (rule.target.kind === "data" && rule.target.dataClass !== undefined) {
    return parts.length === 0 ? [rule.target.dataClass] : [];
  }
  const [only] = parts;
  return parts.length === 1 && only?.kind === "target_data_class_in" ? only.classes : [];
}

type ColumnForbid = { readonly classes: Set<DataClassId>; readonly sources: Set<string> };

/** dataset → command → classes forbidden for every agent, with the denies behind them. */
export function columnForbids(ir: SecurityPolicyIR): Map<string, Map<DbCommand, ColumnForbid>> {
  const result = new Map<string, Map<DbCommand, ColumnForbid>>();
  for (const rule of ir.rules) {
    const classes = unconditionalClasses(rule);
    if (classes.length === 0) {
      continue;
    }
    for (const access of accessesOf(rule, ir)) {
      if (!COLUMN_COMMANDS.has(access.command) || !channelExact(rule, access, ir)) {
        continue;
      }
      const byCommand = result.get(access.dataset.id) ?? new Map<DbCommand, ColumnForbid>();
      const entry = byCommand.get(access.command) ?? { classes: new Set(), sources: new Set() };
      for (const dataClass of classes) {
        entry.classes.add(dataClass);
      }
      entry.sources.add(rule.id);
      byCommand.set(access.command, entry);
      result.set(access.dataset.id, byCommand);
    }
  }
  return result;
}

/**
 * (dataset, command) pairs where allow rules with different column sets AND different row
 * predicates meet. Postgres unions column grants and ORs permissive policies across every role
 * a session holds, so there the database is coarser than the IR (a column of one rule becomes
 * readable under the other rule's rows); such allows are enforced only partially.
 */
export function mixedAllowAccesses(ir: SecurityPolicyIR): ReadonlySet<string> {
  const index = indexOf(ir);
  if (index.mixed !== undefined) {
    return index.mixed;
  }
  const groups = new Map<string, { columns: Set<string>; predicates: Set<string> }>();
  for (const rule of ir.rules) {
    if (rule.effect !== "allow") {
      continue;
    }
    for (const access of accessesOf(rule, ir)) {
      const { predicate } = rulePredicate(rule, access.dataset);
      if (predicate.op === "false") {
        continue;
      }
      const key = accessKey(access);
      const group = groups.get(key) ?? { columns: new Set(), predicates: new Set() };
      group.columns.add(COLUMN_COMMANDS.has(access.command) ? canonicalJson(access.columns) : "*");
      group.predicates.add(canonicalJson(predicate));
      groups.set(key, group);
    }
  }
  index.mixed = new Set(
    [...groups]
      .filter(([, group]) => group.columns.size > 1 && group.predicates.size > 1)
      .map(([key]) => key),
  );
  return index.mixed;
}

/**
 * A deny on a data class withholds columns of that class only when it is unconditional
 * (`unconditionalClasses`); a conditional one protects rows by their class column, while a
 * column of that class in a row of another class stays visible.
 */
function classColumnsUncovered(rule: IRRule, dataset: DatasetDecl): boolean {
  if (unconditionalClasses(rule).length > 0) {
    return false;
  }
  const classes = new Set<string>();
  if (rule.target.kind === "data" && rule.target.dataClass !== undefined) {
    classes.add(rule.target.dataClass);
  }
  for (const part of conjuncts(rule.condition)) {
    if (part.kind === "target_data_class_in") {
      part.classes.forEach((dataClass) => classes.add(dataClass));
    }
  }
  return (
    classes.size > 0 &&
    dataset.columns.some(
      (column) => column.dataClass !== undefined && classes.has(column.dataClass),
    )
  );
}

/** How completely the database layer enforces each rule (for the evidence trail). */
export function databaseEnforcement(rule: IRRule, ir: SecurityPolicyIR): DatabaseEnforcement {
  const accesses = accessesOf(rule, ir);
  if (accesses.length === 0) {
    return "not_applicable";
  }
  if (rule.effect === "deny") {
    const levels = accesses.map((access): DatabaseEnforcement => {
      const { predicate, exact } = rulePredicate(rule, access.dataset);
      if (predicate.op === "false" || !channelExact(rule, access, ir)) {
        return "none";
      }
      return exact && !classColumnsUncovered(rule, access.dataset) ? "full" : "partial";
    });
    if (levels.every((level) => level === "none")) {
      return "none";
    }
    return levels.every((level) => level === "full") ? "full" : "partial";
  }
  const mixed = mixedAllowAccesses(ir);
  const full = accesses.every(
    (access) => rulePredicate(rule, access.dataset).exact && !mixed.has(accessKey(access)),
  );
  return full ? "full" : "partial";
}

// --- Lowering ---------------------------------------------------------------------------------

function policyClauses(
  command: DbCommand,
  predicate: DbPredicate,
): Pick<DbRowPolicy, "using" | "withCheck"> {
  switch (command) {
    case "SELECT":
    case "DELETE":
      return { using: predicate };
    case "INSERT":
      return { withCheck: predicate };
    case "UPDATE":
      return { using: predicate, withCheck: predicate };
  }
}

function factsOf(predicate: DbPredicate, into: Set<SessionFact>): void {
  switch (predicate.op) {
    case "and":
    case "or":
      predicate.args.forEach((arg) => {
        factsOf(arg, into);
      });
      return;
    case "not":
      factsOf(predicate.arg, into);
      return;
    case "column_eq_fact":
    case "fact_present":
    case "fact_contains_all":
    case "fact_int_range":
      into.add(predicate.fact);
      return;
    default:
      return;
  }
}

function role(id: string, agentLabels: readonly string[]): DbRole {
  return {
    id,
    agentLabels: sortedUniqueText(agentLabels),
    login: false,
    superuser: false,
    bypassRowLevelSecurity: false,
    createRole: false,
    createDatabase: false,
    replication: false,
    memberOf: [],
  };
}

type Mergeable<T> = { readonly key: string; readonly value: T; readonly sources: Set<string> };

function mergeInto<T>(
  store: Map<string, Mergeable<T>>,
  key: string,
  value: T,
  source: string,
): void {
  const known = store.get(key);
  if (known === undefined) {
    store.set(key, { key, value, sources: new Set([source]) });
  } else {
    known.sources.add(source);
  }
}

function lowerValid(ir: SecurityPolicyIR): LoweringResult<DatabasePolicySpec> {
  if (ir.rules.some((rule) => rule.obligations.length > 0)) {
    return { ok: false, code: "unsupported_obligation" };
  }
  const labelsOk = ir.rules.every((rule) =>
    rule.subject.agentLabels.every((label) => LABEL_PATTERN.test(label)),
  );
  const roleIdsFit = ir.rules.every(
    (rule) => roleIdFor(rule.subject.agentLabels).length <= MAX_IDENTIFIER_BYTES,
  );
  if (!labelsOk || !roleIdsFit) {
    return { ok: false, code: "unsupported_identifier" };
  }
  const datasets = ir.resources.filter((resource) => resource.kind === "dataset");
  const forbids = columnForbids(ir);
  const forbiddenColumns = (dataset: DatasetDecl, command: DbCommand): Set<string> => {
    const classes = forbids.get(dataset.id)?.get(command)?.classes ?? new Set<DataClassId>();
    return new Set(
      dataset.columns
        .filter((column) => column.dataClass !== undefined && classes.has(column.dataClass))
        .map((column) => column.name),
    );
  };

  const roles = new Map<string, DbRole>();
  const grants = new Map<string, Mergeable<Omit<DbGrant, "sources">>>();
  const grantColumns = new Map<string, Set<string>>();
  const policies = new Map<string, Mergeable<Omit<DbRowPolicy, "sources">>>();

  for (const rule of ir.rules) {
    const labels = rule.subject.agentLabels;
    const roleId = roleIdFor(labels);
    if (rule.effect === "allow" || labels.length > 0) {
      roles.set(roleId, role(roleId, labels));
    }
    for (const access of accessesOf(rule, ir)) {
      const { dataset, command } = access;
      const { predicate } = rulePredicate(rule, dataset);
      if (rule.effect === "allow") {
        if (predicate.op === "false") {
          continue; // the rule never allows anything on this dataset
        }
        const denied = forbiddenColumns(dataset, command);
        const columns = access.columns.filter((column) => !denied.has(column));
        const columnScoped = COLUMN_COMMANDS.has(command);
        if (columnScoped && columns.length === 0) {
          continue;
        }
        const grantKey = canonicalJson([roleId, dataset.id, command]);
        mergeInto(
          grants,
          grantKey,
          { grantee: roleId, table: dataset.id, privilege: command, withGrantOption: false },
          rule.id,
        );
        if (columnScoped) {
          const known = grantColumns.get(grantKey) ?? new Set<string>();
          columns.forEach((column) => known.add(column));
          grantColumns.set(grantKey, known);
        }
        const policy: Omit<DbRowPolicy, "sources"> = {
          table: dataset.id,
          command,
          mode: "permissive",
          appliesTo: roleId,
          ...policyClauses(command, predicate),
        };
        mergeInto(policies, canonicalJson(policy), policy, rule.id);
      } else {
        if (predicate.op === "false" || !channelExact(rule, access, ir)) {
          continue; // not enforceable at this layer without denying what the IR allows
        }
        const policy: Omit<DbRowPolicy, "sources"> = {
          table: dataset.id,
          command,
          mode: "restrictive",
          appliesTo: labels.length === 0 ? PUBLIC : roleId,
          ...policyClauses(command, not(predicate)),
        };
        mergeInto(policies, canonicalJson(policy), policy, rule.id);
      }
    }
  }

  const revokes: DbRevoke[] = datasets.map((dataset) => ({
    from: PUBLIC,
    table: dataset.id,
    privileges: "ALL",
    sources: [],
  }));
  for (const dataset of datasets) {
    const byColumns = new Map<
      string,
      { privileges: DbPrivilege[]; columns: string[]; sources: Set<string> }
    >();
    for (const [command, entry] of forbids.get(dataset.id) ?? []) {
      const columns = sortedUniqueText([...forbiddenColumns(dataset, command)]);
      if (columns.length === 0) {
        continue;
      }
      const key = canonicalJson(columns);
      const known = byColumns.get(key) ?? { privileges: [], columns, sources: new Set<string>() };
      known.privileges.push(command);
      entry.sources.forEach((source) => known.sources.add(source));
      byColumns.set(key, known);
    }
    for (const { privileges, columns, sources } of byColumns.values()) {
      revokes.push({
        from: PUBLIC,
        table: dataset.id,
        privileges: [...new Set(privileges)].sort(compareCodeUnits),
        columns,
        sources: sortedUniqueText([...sources]),
      });
    }
  }

  const grantList: DbGrant[] = [...grants.values()].map(({ key, value, sources }) => {
    const columns = grantColumns.get(key);
    return {
      grantee: value.grantee,
      table: value.table,
      privilege: value.privilege,
      ...(columns === undefined ? {} : { columns: sortedUniqueText([...columns]) }),
      withGrantOption: value.withGrantOption,
      sources: sortedUniqueText([...sources]),
    };
  });
  const policyList: DbRowPolicy[] = [...policies.values()].map(({ value, sources }) => ({
    ...value,
    sources: sortedUniqueText([...sources]),
  }));
  const facts = new Set<SessionFact>();
  for (const policy of policyList) {
    for (const predicate of [policy.using, policy.withCheck]) {
      if (predicate !== undefined) {
        factsOf(predicate, facts);
      }
    }
  }

  const spec: DatabasePolicySpec = {
    version: "db-v1",
    sessionFacts: [...facts]
      .sort(compareCodeUnits)
      .map((fact) => ({ fact, ...SESSION_SETTINGS[fact] })),
    roles: sortedUniqueCanonical([...roles.values()]),
    tables: sortedUniqueCanonical(
      datasets.map((dataset) => ({
        name: dataset.id,
        dataClassColumn: dataset.dataClassColumn,
        ...(dataset.branchColumn === undefined ? {} : { branchColumn: dataset.branchColumn }),
        rowLevelSecurity: { enabled: true, forced: true },
      })),
    ),
    grants: sortedUniqueCanonical(grantList),
    rowPolicies: sortedUniqueCanonical(policyList),
    revokes: sortedUniqueCanonical(revokes),
  };

  const artifacts = new Map<string, string[]>(ir.rules.map((rule) => [rule.id, []]));
  const link = (sources: readonly string[], artifact: string): void => {
    sources.forEach((source) => artifacts.get(source)?.push(artifact));
  };
  spec.grants.forEach((grant, index) => {
    link(grant.sources, `grants[${String(index)}]`);
  });
  spec.rowPolicies.forEach((policy, index) => {
    link(policy.sources, `rowPolicies[${String(index)}]`);
  });
  spec.revokes.forEach((revoke, index) => {
    link(revoke.sources, `revokes[${String(index)}]`);
  });
  const trace = [...artifacts.entries()].map(([ruleId, list]) => ({ ruleId, artifacts: list }));
  return deepFreeze({ ok: true, output: spec, trace });
}

function lower(input: unknown): LoweringResult<DatabasePolicySpec> {
  try {
    const validated = validateIR(input);
    return validated.ok ? lowerValid(validated.ir) : { ok: false, code: "invalid_ir" };
  } catch {
    return { ok: false, code: "lowering_error" };
  }
}

/** IR → database policy spec. */
export const databaseLowering: Lowering<DatabasePolicySpec> = Object.freeze({
  layer: "database",
  lower,
});
