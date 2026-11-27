import { buildAuthzSchemaV1, type ToolArgumentsSpec } from "@mcpshield/policy-engine";
import { z } from "zod";

import {
  compareCodeUnits,
  contentId,
  deepFreeze,
  isSafeText,
  safePath,
  snapshotPlain,
  sortedUniqueCanonical,
  sortedUniqueNumbers,
  sortedUniqueText,
  canonicalJson,
} from "./canonical";
import type {
  ArgumentTest,
  Atom,
  Condition,
  DataClassId,
  IRArgumentType,
  IRRule,
  SecurityPolicyIR,
} from "./types";

/**
 * The IR's own boundary: every lowering and the cross-layer check accept IR as untrusted input,
 * snapshot it, parse it strictly, normalize it to its canonical form and check the invariants a
 * backend relies on. Anything else is `invalid_ir`; nothing is guessed or repaired.
 */

export const LIMITS = {
  maxName: 256,
  maxLiteral: 1_024,
  maxDeclarations: 256,
  maxRules: 200,
  maxSet: 64,
  maxTests: 32,
  maxConditionDepth: 16,
  maxConditionNodes: 256,
} as const;

/** Tool argument names (the engine's schema identifier rule). */
export const ARGUMENT_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** Dataset and column names: plain lowercase SQL identifiers, no quoting needed. */
export const DB_IDENTIFIER_PATTERN = /^[a-z_][a-z0-9_]{0,62}$/;

export const DATA_CLASSES = [
  "public",
  "internal",
  "pii",
  "banking_secrecy",
] as const satisfies readonly DataClassId[];

export const ARGUMENT_TYPES = [
  "string",
  "long",
  "boolean",
  "set<string>",
  "set<long>",
  "set<boolean>",
] as const satisfies readonly IRArgumentType[];

// --- Network endpoints -------------------------------------------------------------------------

export const NETWORK_ZONES = ["loopback", "internal", "external"] as const;
/** Scheme-like protocol token (IANA style): open set, lowercase. */
export const PROTOCOL_PATTERN = /^[a-z][a-z0-9+.-]{0,31}$/;
const LABEL_PATTERN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_PATTERN = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_GROUP = /^[0-9a-f]{1,4}$/;

/** The eight 16-bit groups of an IPv6 literal (no embedded IPv4, no zone index), or undefined. */
export function parseIpv6(host: string): number[] | undefined {
  if (!host.includes(":") || host.length > 39) {
    return undefined;
  }
  const halves = host.split("::");
  if (halves.length > 2) {
    return undefined;
  }
  const groupsOf = (part: string): number[] | undefined => {
    if (part === "") {
      return [];
    }
    const groups = part.split(":");
    return groups.every((group) => IPV6_GROUP.test(group))
      ? groups.map((group) => Number.parseInt(group, 16))
      : undefined;
  };
  const head = groupsOf(halves[0] ?? "");
  const tail = halves.length === 2 ? groupsOf(halves[1] ?? "") : [];
  if (head === undefined || tail === undefined) {
    return undefined;
  }
  if (halves.length === 1) {
    return head.length === 8 ? head : undefined;
  }
  const missing = 8 - head.length - tail.length;
  return missing >= 1 ? [...head, ...Array<number>(missing).fill(0), ...tail] : undefined;
}

/**
 * A DNS name whose last label is not all digits (so numeric and hex spellings of addresses are
 * not names), or `*.` before at least two labels.
 */
function isHostname(host: string): boolean {
  const wildcard = host.startsWith("*.");
  const labels = (wildcard ? host.slice(2) : host).split(".");
  if (labels.length < (wildcard ? 2 : 1) || !labels.every((label) => LABEL_PATTERN.test(label))) {
    return false;
  }
  const last = labels[labels.length - 1] ?? "";
  return !/^\d+$/.test(last);
}

/** Lowercase hostname (optionally `*.suffix`), IPv4 or IPv6 literal, at most 253 characters. */
export function isValidHost(host: string): boolean {
  return (
    host.length <= 253 &&
    (isHostname(host) || IPV4_PATTERN.test(host) || parseIpv6(host) !== undefined)
  );
}

/**
 * Loopback literals: `localhost` and its subdomains, 127.0.0.0/8 and ::1 in any spelling. A
 * destination is declared in the loopback zone exactly when it is one of these.
 */
export function isLoopbackHost(host: string): boolean {
  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }
  if (IPV4_PATTERN.test(host)) {
    return host.startsWith("127.");
  }
  const groups = parseIpv6(host);
  return (
    groups !== undefined && groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1
  );
}

// --- Schema ---------------------------------------------------------------------------------

const name = z
  .string()
  .min(1)
  .max(LIMITS.maxName)
  .refine((value) => isSafeText(value, false));
const literal = z
  .string()
  .max(LIMITS.maxLiteral)
  .refine((value) => isSafeText(value, false));
const dataClass = z.enum(DATA_CLASSES);
const smallSet = <Item extends z.ZodType>(item: Item) => z.array(item).min(1).max(LIMITS.maxSet);

export const hostSchema = z.string().refine(isValidHost);
export const portSchema = z.int().min(1).max(65_535);
export const protocolSchema = z.string().regex(PROTOCOL_PATTERN);
export const zoneSchema = z.enum(NETWORK_ZONES);

const endpointSchema = z.strictObject({
  id: name,
  host: hostSchema,
  port: portSchema,
  protocol: protocolSchema,
  zone: zoneSchema,
});

const argumentTest = z.discriminatedUnion("op", [
  z.strictObject({ op: z.literal("eq"), value: z.union([literal, z.int(), z.boolean()]) }),
  z.strictObject({
    op: z.literal("in"),
    values: z.union([smallSet(literal), smallSet(z.int())]),
  }),
  z.strictObject({ op: z.enum(["gte", "lte"]), value: z.int() }),
]);

const atomSchemas = [
  z.strictObject({ kind: z.literal("acting_for_user") }),
  z.strictObject({ kind: z.literal("actor_has_roles"), roles: smallSet(name) }),
  z.strictObject({ kind: z.literal("target_branch_is_actor_branch") }),
  z.strictObject({ kind: z.literal("target_branch_in"), branches: smallSet(name) }),
  z.strictObject({
    kind: z.literal("request_hour_in"),
    from: z.int().min(0).max(23),
    to: z.int().min(1).max(24),
  }),
  z.strictObject({ kind: z.literal("target_data_class_in"), classes: smallSet(dataClass) }),
  z.strictObject({
    kind: z.literal("argument"),
    name,
    tests: z.array(argumentTest).min(1).max(LIMITS.maxTests),
    whenAbsent: z.enum(["fails", "holds"]),
  }),
] as const;

export const conditionSchema: z.ZodType<Condition> = z.lazy(() =>
  z.discriminatedUnion("kind", [
    ...atomSchemas,
    z.strictObject({ kind: z.literal("all_of"), of: z.array(conditionSchema).max(LIMITS.maxSet) }),
    z.strictObject({ kind: z.literal("any_of"), of: z.array(conditionSchema).max(LIMITS.maxSet) }),
    z.strictObject({ kind: z.literal("not"), of: conditionSchema }),
  ]),
);

const ruleSchema = z.strictObject({
  id: name,
  effect: z.enum(["allow", "deny"]),
  subject: z.strictObject({ agentLabels: z.array(name).max(LIMITS.maxSet) }),
  actions: z
    .array(z.enum(["invoke", "read", "write"]))
    .min(1)
    .max(3),
  target: z.discriminatedUnion("kind", [
    z.strictObject({ kind: z.literal("tool"), tool: name }),
    z.strictObject({ kind: z.literal("any_tool") }),
    z.strictObject({ kind: z.literal("data"), dataClass: dataClass.exactOptional() }),
  ]),
  condition: conditionSchema,
  obligations: z
    .array(z.strictObject({ kind: z.literal("co_sign"), role: name }))
    .max(LIMITS.maxSet),
});

const toolSchema = z.strictObject({
  kind: z.literal("tool"),
  id: name,
  arguments: z
    .array(z.strictObject({ name, type: z.enum(ARGUMENT_TYPES), required: z.boolean() }))
    .max(LIMITS.maxDeclarations),
  effects: z
    .array(
      z.strictObject({
        dataset: name,
        operation: z.enum(["read", "write", "delete"]),
        columns: z.array(name).max(LIMITS.maxDeclarations),
      }),
    )
    .max(LIMITS.maxDeclarations),
  endpoints: z.array(endpointSchema).max(LIMITS.maxDeclarations),
});

const datasetSchema = z.strictObject({
  kind: z.literal("dataset"),
  id: name,
  columns: z
    .array(z.strictObject({ name, dataClass: dataClass.exactOptional() }))
    .min(1)
    .max(LIMITS.maxDeclarations),
  dataClassColumn: name,
  branchColumn: name.exactOptional(),
});

export const irSchema = z.strictObject({
  version: z.literal("ir-v1"),
  subjects: z
    .array(
      z.discriminatedUnion("kind", [
        z.strictObject({ kind: z.literal("agent_label"), id: name }),
        z.strictObject({ kind: z.literal("user_role"), id: name }),
      ]),
    )
    .max(LIMITS.maxDeclarations * 2),
  resources: z
    .array(z.discriminatedUnion("kind", [toolSchema, datasetSchema]))
    .max(LIMITS.maxDeclarations * 2),
  dataClasses: z.array(z.strictObject({ id: dataClass })).max(DATA_CLASSES.length),
  branches: z.array(z.strictObject({ id: name })).max(LIMITS.maxDeclarations),
  rules: z.array(ruleSchema).max(LIMITS.maxRules),
}) satisfies z.ZodType<SecurityPolicyIR>;

/** Schema field names: the only non-index path segments a diagnostic may echo. */
export const IR_PATH_FIELDS: ReadonlySet<string> = new Set([
  "actions",
  "agentLabels",
  "arguments",
  "branchColumn",
  "branches",
  "classes",
  "columns",
  "condition",
  "dataClass",
  "dataClassColumn",
  "dataClasses",
  "dataset",
  "effect",
  "effects",
  "endpoints",
  "from",
  "host",
  "id",
  "kind",
  "name",
  "obligations",
  "of",
  "op",
  "operation",
  "port",
  "protocol",
  "required",
  "resources",
  "role",
  "roles",
  "rules",
  "subject",
  "subjects",
  "target",
  "tests",
  "to",
  "tool",
  "type",
  "value",
  "values",
  "version",
  "whenAbsent",
  "zone",
]);

// --- Normalization ---------------------------------------------------------------------------

const RANK: Readonly<Record<Condition["kind"], number>> = {
  acting_for_user: 0,
  actor_has_roles: 1,
  target_branch_is_actor_branch: 2,
  target_branch_in: 3,
  request_hour_in: 4,
  target_data_class_in: 5,
  argument: 6,
  all_of: 7,
  any_of: 8,
  not: 9,
};

/** Canonical order of conjuncts and disjuncts: fixed kind rank, then canonical content. */
export function conditionKey(condition: Condition): string {
  return `${String(RANK[condition.kind])}\u0000${canonicalJson(condition)}`;
}

function sortedUniqueConditions(conditions: readonly Condition[]): Condition[] {
  const byKey = new Map<string, Condition>();
  for (const condition of conditions) {
    byKey.set(conditionKey(condition), condition);
  }
  return [...byKey.entries()]
    .sort(([left], [right]) => compareCodeUnits(left, right))
    .map(([, condition]) => condition);
}

function normalizeTest(test: ArgumentTest): ArgumentTest {
  if (test.op !== "in") {
    return test;
  }
  const { values } = test;
  return typeof values[0] === "number"
    ? {
        op: "in",
        values: sortedUniqueNumbers(
          values.filter((value): value is number => typeof value === "number"),
        ),
      }
    : {
        op: "in",
        values: sortedUniqueText(
          values.filter((value): value is string => typeof value === "string"),
        ),
      };
}

function normalizeAtom(atom: Atom): Atom {
  switch (atom.kind) {
    case "actor_has_roles":
      return { kind: atom.kind, roles: sortedUniqueText(atom.roles) };
    case "target_branch_in":
      return { kind: atom.kind, branches: sortedUniqueText(atom.branches) };
    case "target_data_class_in":
      return {
        kind: atom.kind,
        classes: sortedUniqueText(atom.classes).filter((value): value is DataClassId =>
          DATA_CLASSES.some((known) => known === value),
        ),
      };
    case "argument":
      return {
        kind: atom.kind,
        name: atom.name,
        tests: sortedUniqueCanonical(atom.tests.map(normalizeTest)),
        whenAbsent: atom.whenAbsent,
      };
    case "acting_for_user":
    case "target_branch_is_actor_branch":
    case "request_hour_in":
      return atom;
  }
}

function normalizeNode(condition: Condition): Condition {
  switch (condition.kind) {
    case "all_of":
    case "any_of": {
      const children = condition.of
        .map(normalizeNode)
        .flatMap((child) => (child.kind === condition.kind ? child.of : [child]));
      const unique = sortedUniqueConditions(children);
      const [only] = unique;
      return unique.length === 1 && only !== undefined
        ? only
        : { kind: condition.kind, of: unique };
    }
    case "not": {
      const child = normalizeNode(condition.of);
      return child.kind === "not" ? child.of : { kind: "not", of: child };
    }
    default:
      return normalizeAtom(condition);
  }
}

/** Canonical condition: a root `all`, flattened, sorted and de-duplicated. */
export function normalizeCondition(condition: Condition): Condition {
  const node = normalizeNode(condition);
  return node.kind === "all_of" ? node : { kind: "all_of", of: [node] };
}

/** The conjuncts of a canonical root condition. */
export function conjuncts(condition: Condition): readonly Condition[] {
  return condition.kind === "all_of" ? condition.of : [condition];
}

export type RuleContent = Omit<IRRule, "id">;

function normalizeRuleContent(rule: RuleContent): RuleContent {
  return {
    effect: rule.effect,
    subject: { agentLabels: sortedUniqueText(rule.subject.agentLabels) },
    actions: sortedUniqueText(rule.actions).filter(
      (action): action is IRRule["actions"][number] =>
        action === "invoke" || action === "read" || action === "write",
    ),
    target: rule.target,
    condition: normalizeCondition(rule.condition),
    obligations: sortedUniqueCanonical(rule.obligations),
  };
}

export function ruleIdOf(content: RuleContent): string {
  return contentId("ir", normalizeRuleContent(content));
}

/** Normalizes a rule and gives it its content address. */
export function buildRule(content: RuleContent): IRRule {
  const normalized = normalizeRuleContent(content);
  return { id: contentId("ir", normalized), ...normalized };
}

/**
 * The single closed `ToolArguments` record of the v1 authorization model, as policy-compiler
 * builds it: one type per name; required only if every tool declares and requires it.
 */
export function mergedArgumentSpec(resources: SecurityPolicyIR["resources"]): ToolArgumentsSpec {
  const tools = resources.filter((resource) => resource.kind === "tool");
  const types = new Map<string, IRArgumentType>();
  const requiredBy = new Map<string, number>();
  for (const tool of tools) {
    for (const argument of tool.arguments) {
      types.set(argument.name, argument.type);
      if (argument.required) {
        requiredBy.set(argument.name, (requiredBy.get(argument.name) ?? 0) + 1);
      }
    }
  }
  // Own data properties only (Object.fromEntries never invokes a `__proto__` setter), so the
  // engine's schema builder sees and rejects such a name instead of a silently rebased object.
  return Object.fromEntries(
    [...types.entries()]
      .sort(([a], [b]) => compareCodeUnits(a, b))
      .map(([argument, type]) => [
        argument,
        requiredBy.get(argument) === tools.length ? { type, required: true } : { type },
      ]),
  );
}

// --- Invariants -------------------------------------------------------------------------------

const TYPE_FITS: Readonly<
  Record<ArgumentTest["op"], (type: IRArgumentType, test: ArgumentTest) => boolean>
> = {
  eq: (type, test) =>
    test.op === "eq" &&
    ((type === "long" && typeof test.value === "number") ||
      (type === "string" && typeof test.value === "string") ||
      (type === "boolean" && typeof test.value === "boolean")),
  gte: (type) => type === "long",
  lte: (type) => type === "long",
  // Scalars only: on a set, "in" is ambiguous and both readings have bypasses (compiler rule).
  in: (type, test) =>
    test.op === "in" && (typeof test.values[0] === "number" ? type === "long" : type === "string"),
};

/** True if no value satisfies every test (eq, in and bounds intersected); compiler parity. */
export function unsatisfiable(tests: readonly ArgumentTest[]): boolean {
  let lower = Number.MIN_SAFE_INTEGER;
  let upper = Number.MAX_SAFE_INTEGER;
  let candidates: Set<string | number | boolean> | undefined;
  const restrict = (values: readonly (string | number | boolean)[]): void => {
    const allowed = new Set(values);
    candidates =
      candidates === undefined
        ? allowed
        : new Set([...candidates].filter((value) => allowed.has(value)));
  };
  for (const test of tests) {
    switch (test.op) {
      case "gte":
        lower = Math.max(lower, test.value);
        break;
      case "lte":
        upper = Math.min(upper, test.value);
        break;
      case "eq":
        restrict([test.value]);
        break;
      case "in":
        restrict(test.values);
        break;
    }
  }
  if (lower > upper) {
    return true;
  }
  if (candidates === undefined) {
    return false;
  }
  return ![...candidates].some(
    (value) => typeof value !== "number" || (value >= lower && value <= upper),
  );
}

type Path = (string | number)[];

function duplicateIndex(keys: readonly string[]): number | undefined {
  const seen = new Set<string>();
  for (const [index, key] of keys.entries()) {
    if (seen.has(key)) {
      return index;
    }
    seen.add(key);
  }
  return undefined;
}

const ACTOR_ATOMS: ReadonlySet<Condition["kind"]> = new Set([
  "actor_has_roles",
  "target_branch_is_actor_branch",
]);

type RuleScope = {
  readonly roles: ReadonlySet<string>;
  readonly branches: ReadonlySet<string>;
  readonly classes: ReadonlySet<string>;
  /** Argument declarations of the rule's single target tool, when it has one. */
  readonly toolArguments: ReadonlyMap<string, IRArgumentType> | undefined;
  readonly dataSelectorClass: boolean;
};

function checkAtom(atom: Atom, scope: RuleScope, path: Path): Path | undefined {
  switch (atom.kind) {
    case "actor_has_roles":
      return atom.roles.findIndex((role) => !scope.roles.has(role)) === -1
        ? undefined
        : [...path, "roles"];
    case "target_branch_in":
      return atom.branches.findIndex((branch) => !scope.branches.has(branch)) === -1
        ? undefined
        : [...path, "branches"];
    case "target_data_class_in":
      if (scope.dataSelectorClass) {
        return path;
      }
      return atom.classes.every((value) => scope.classes.has(value))
        ? undefined
        : [...path, "classes"];
    case "request_hour_in":
      return atom.from < atom.to ? undefined : path;
    case "argument": {
      const type = scope.toolArguments?.get(atom.name);
      if (type === undefined) {
        return [...path, "name"];
      }
      const misfit = atom.tests.findIndex((test) => !TYPE_FITS[test.op](type, test));
      if (misfit !== -1) {
        return [...path, "tests", misfit];
      }
      return unsatisfiable(atom.tests) ? [...path, "tests"] : undefined;
    }
    case "acting_for_user":
    case "target_branch_is_actor_branch":
      return undefined;
  }
}

function checkCondition(
  condition: Condition,
  scope: RuleScope,
  path: Path,
  depth: number,
  counter: { nodes: number },
): Path | undefined {
  counter.nodes += 1;
  if (depth > LIMITS.maxConditionDepth || counter.nodes > LIMITS.maxConditionNodes) {
    return path;
  }
  switch (condition.kind) {
    case "all_of":
    case "any_of": {
      // An empty `all_of` is "true" and only allowed as the root; an empty `any_of` never is.
      if (condition.of.length === 0 && (condition.kind === "any_of" || depth > 0)) {
        return path;
      }
      if (condition.kind === "all_of") {
        const kinds = condition.of.map((child) =>
          child.kind === "argument" ? `argument:${child.name}` : child.kind,
        );
        const singular = kinds.filter(
          (kind) => kind !== "all_of" && kind !== "any_of" && kind !== "not",
        );
        const duplicate = duplicateIndex(singular);
        if (duplicate !== undefined) {
          return [...path, "of"];
        }
        const guarded = kinds.includes("acting_for_user");
        const unguarded = condition.of.findIndex(
          (child) => ACTOR_ATOMS.has(child.kind) && !guarded,
        );
        if (unguarded !== -1) {
          return [...path, "of", unguarded];
        }
      } else {
        const bare = condition.of.findIndex((child) => ACTOR_ATOMS.has(child.kind));
        if (bare !== -1) {
          return [...path, "of", bare];
        }
      }
      for (const [index, child] of condition.of.entries()) {
        const issue = checkCondition(child, scope, [...path, "of", index], depth + 1, counter);
        if (issue !== undefined) {
          return issue;
        }
      }
      return undefined;
    }
    case "not":
      if (ACTOR_ATOMS.has(condition.of.kind)) {
        return [...path, "of"];
      }
      return checkCondition(condition.of, scope, [...path, "of"], depth + 1, counter);
    default:
      return checkAtom(condition, scope, path);
  }
}

function checkInvariants(ir: SecurityPolicyIR): Path | undefined {
  const labels = new Set<string>();
  const roles = new Set<string>();
  const subjectDuplicate = duplicateIndex(ir.subjects.map((s) => `${s.kind}:${s.id}`));
  if (subjectDuplicate !== undefined) {
    return ["subjects", subjectDuplicate];
  }
  for (const subject of ir.subjects) {
    (subject.kind === "agent_label" ? labels : roles).add(subject.id);
  }
  const classDuplicate = duplicateIndex(ir.dataClasses.map((entry) => entry.id));
  if (classDuplicate !== undefined) {
    return ["dataClasses", classDuplicate];
  }
  const classes = new Set<string>(ir.dataClasses.map((entry) => entry.id));
  const branchDuplicate = duplicateIndex(ir.branches.map((entry) => entry.id));
  if (branchDuplicate !== undefined) {
    return ["branches", branchDuplicate];
  }
  const branches = new Set(ir.branches.map((entry) => entry.id));

  const resourceDuplicate = duplicateIndex(ir.resources.map((r) => `${r.kind}:${r.id}`));
  if (resourceDuplicate !== undefined) {
    return ["resources", resourceDuplicate];
  }
  const datasets = new Map<string, ReadonlySet<string>>();
  const tools = new Map<string, ReadonlyMap<string, IRArgumentType>>();
  const argumentTypes = new Map<string, IRArgumentType>();
  for (const [index, resource] of ir.resources.entries()) {
    if (resource.kind !== "dataset") {
      continue;
    }
    const columnNames = resource.columns.map((column) => column.name);
    const bad =
      !DB_IDENTIFIER_PATTERN.test(resource.id) ||
      duplicateIndex(columnNames) !== undefined ||
      columnNames.some((column) => !DB_IDENTIFIER_PATTERN.test(column)) ||
      !columnNames.includes(resource.dataClassColumn) ||
      (resource.branchColumn !== undefined && !columnNames.includes(resource.branchColumn)) ||
      resource.columns.some(
        (column) => column.dataClass !== undefined && !classes.has(column.dataClass),
      );
    if (bad) {
      return ["resources", index];
    }
    datasets.set(resource.id, new Set(columnNames));
  }
  for (const [index, resource] of ir.resources.entries()) {
    if (resource.kind !== "tool") {
      continue;
    }
    const names = resource.arguments.map((argument) => argument.name);
    if (
      duplicateIndex(names) !== undefined ||
      names.some((argumentName) => !ARGUMENT_NAME_PATTERN.test(argumentName))
    ) {
      return ["resources", index, "arguments"];
    }
    for (const argument of resource.arguments) {
      const known = argumentTypes.get(argument.name);
      if (known !== undefined && known !== argument.type) {
        return ["resources", index, "arguments"];
      }
      argumentTypes.set(argument.name, argument.type);
    }
    for (const [effectIndex, effect] of resource.effects.entries()) {
      const columns = datasets.get(effect.dataset);
      const bad =
        columns === undefined ||
        (effect.operation === "delete"
          ? effect.columns.length > 0
          : effect.columns.length === 0 || effect.columns.some((column) => !columns.has(column)));
      if (bad) {
        return ["resources", index, "effects", effectIndex];
      }
    }
    if (duplicateIndex(resource.endpoints.map((endpoint) => endpoint.id)) !== undefined) {
      return ["resources", index, "endpoints"];
    }
    for (const [endpointIndex, endpoint] of resource.endpoints.entries()) {
      if (isLoopbackHost(endpoint.host) !== (endpoint.zone === "loopback")) {
        return ["resources", index, "endpoints", endpointIndex];
      }
    }
    tools.set(
      resource.id,
      new Map(resource.arguments.map((argument) => [argument.name, argument.type])),
    );
  }

  // The engine's identifier rule for the closed ToolArguments record (reserved words, `__`).
  try {
    buildAuthzSchemaV1(mergedArgumentSpec(ir.resources));
  } catch {
    return ["resources"];
  }

  for (const [index, rule] of ir.rules.entries()) {
    const path: Path = ["rules", index];
    if (rule.subject.agentLabels.some((label) => !labels.has(label))) {
      return [...path, "subject"];
    }
    const { target } = rule;
    const toolTarget = target.kind === "tool" || target.kind === "any_tool";
    const actionsFit = toolTarget
      ? rule.actions.every((action) => action === "invoke")
      : rule.actions.every((action) => action !== "invoke");
    if (!actionsFit) {
      return [...path, "actions"];
    }
    if (target.kind === "tool" && !tools.has(target.tool)) {
      return [...path, "target"];
    }
    if (
      target.kind === "data" &&
      target.dataClass !== undefined &&
      !classes.has(target.dataClass)
    ) {
      return [...path, "target"];
    }
    // Checked in canonical form: the root is an `all`, so guards are always visible.
    const conditionIssue = checkCondition(
      normalizeCondition(rule.condition),
      {
        roles,
        branches,
        classes,
        toolArguments: target.kind === "tool" ? tools.get(target.tool) : undefined,
        dataSelectorClass: target.kind === "data" && target.dataClass !== undefined,
      },
      [...path, "condition"],
      0,
      { nodes: 0 },
    );
    if (conditionIssue !== undefined) {
      return conditionIssue;
    }
    if (rule.obligations.some((obligation) => !roles.has(obligation.role))) {
      return [...path, "obligations"];
    }
  }
  return undefined;
}

export type IRValidation =
  | { readonly ok: true; readonly ir: SecurityPolicyIR }
  | { readonly ok: false; readonly code: "invalid_ir"; readonly path: string };

function invalid(segments: readonly PropertyKey[]): IRValidation {
  return { ok: false, code: "invalid_ir", path: safePath("ir", segments, IR_PATH_FIELDS) };
}

/** Canonical order of the declarations and rules of a valid IR. */
export function normalizeIR(ir: SecurityPolicyIR): SecurityPolicyIR {
  return {
    version: ir.version,
    subjects: sortedUniqueCanonical(ir.subjects),
    resources: sortedUniqueCanonical(
      ir.resources.map((resource) =>
        resource.kind === "tool"
          ? {
              ...resource,
              arguments: sortedUniqueCanonical(resource.arguments),
              effects: sortedUniqueCanonical(
                resource.effects.map((effect) => ({
                  ...effect,
                  columns: sortedUniqueText(effect.columns),
                })),
              ),
              endpoints: sortedUniqueCanonical(resource.endpoints),
            }
          : { ...resource, columns: sortedUniqueCanonical(resource.columns) },
      ),
    ),
    dataClasses: sortedUniqueCanonical(ir.dataClasses),
    branches: sortedUniqueCanonical(ir.branches),
    rules: sortedUniqueCanonical(ir.rules.map((rule) => buildRule(rule))).sort((left, right) =>
      compareCodeUnits(left.id, right.id),
    ),
  };
}

/**
 * Untrusted IR → its canonical, frozen form, or `invalid_ir` with a value-free path.
 * Rule ids must be the content addresses of the rules. Never throws.
 */
export function validateIR(input: unknown): IRValidation {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return invalid(snapshot.path);
    }
    const parsed = irSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return invalid(parsed.error.issues[0]?.path ?? []);
    }
    const ir: SecurityPolicyIR = parsed.data;
    const issue = checkInvariants(ir);
    if (issue !== undefined) {
      return invalid(issue);
    }
    const ruleDuplicate = duplicateIndex(ir.rules.map((rule) => rule.id));
    if (ruleDuplicate !== undefined) {
      return invalid(["rules", ruleDuplicate, "id"]);
    }
    for (const [index, rule] of ir.rules.entries()) {
      if (ruleIdOf(rule) !== rule.id) {
        return invalid(["rules", index, "id"]);
      }
    }
    return { ok: true, ir: deepFreeze(normalizeIR(ir)) };
  } catch {
    return invalid([]);
  }
}
