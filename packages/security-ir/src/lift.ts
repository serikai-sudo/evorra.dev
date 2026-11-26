import type {
  ArgumentConstraint,
  CompileProposal,
  CompilerContext,
  PolicyIntent,
} from "@mcpshield/policy-compiler";
import { buildAuthzSchemaV1 } from "@mcpshield/policy-engine";
import { z } from "zod";

import {
  compareCodeUnits,
  isSafeText,
  safePath,
  snapshotPlain,
  sortedUniqueText,
} from "./canonical";
import type {
  ArgumentTest,
  Atom,
  DataEffect,
  DataOperation,
  IRAction,
  IRArgumentType,
  IRRule,
  LiftErrorCode,
  LiftResult,
  NetworkZone,
  ResourceDecl,
  SecurityPolicyIR,
  TargetSelector,
} from "./types";
import {
  ARGUMENT_TYPES,
  buildRule,
  DATA_CLASSES,
  DB_IDENTIFIER_PATTERN,
  hostSchema,
  mergedArgumentSpec,
  portSchema,
  protocolSchema,
  zoneSchema,
  normalizeIR,
  unsatisfiable,
  validateIR,
} from "./validate";

/**
 * Lift: a policy-compiler proposal (the model's intents) → Security IR. Both inputs are
 * untrusted: they are snapshotted and parsed with mirrors of the compiler's own schemas (a type
 * drift breaks `pnpm typecheck`), and the compiler's static checks are applied, so whatever
 * the compiler rejects before rendering, lift rejects too. Normalization is deterministic:
 * sorting and de-duplication as in render.ts, implicit conditions made explicit.
 */

/** Storage bindings: which datasets exist and what each tool does to them. */
export type StorageBindings = {
  readonly datasets: readonly {
    readonly id: string;
    readonly columns: readonly {
      readonly name: string;
      readonly dataClass?: (typeof DATA_CLASSES)[number];
    }[];
    readonly dataClassColumn: string;
    readonly branchColumn?: string;
  }[];
  readonly toolEffects: readonly {
    readonly tool: string;
    readonly dataset: string;
    readonly operation: DataOperation;
    readonly columns: readonly string[];
  }[];
};

/** Network bindings: where each tool's upstream lives, for the network and data-flow layers. */
export type NetworkBindings = {
  readonly endpoints: readonly {
    readonly tool: string;
    readonly id: string;
    readonly host: string;
    readonly port: number;
    readonly protocol: string;
    readonly zone: NetworkZone;
  }[];
};

/** The compiler's vocabulary plus optional storage and network bindings for the other layers. */
export type IRVocabulary = CompilerContext & {
  readonly storage?: StorageBindings;
  readonly network?: NetworkBindings;
};

// --- Mirrors of the compiler's schemas (limits included) ------------------------------------

const LIMITS = {
  maxName: 256,
  maxVocabulary: 256,
  maxRules: 200,
  maxSetPerRule: 16,
  maxConstraints: 32,
  maxInValues: 64,
  maxLiteral: 1_024,
  maxQuestions: 10,
  maxQuestionLength: 500,
} as const;

const ACTIONS = ["invokeTool", "readData", "writeData"] as const;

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
const dbIdentifier = z.string().regex(DB_IDENTIFIER_PATTERN);
const smallSet = <Item extends z.ZodType>(item: Item) =>
  z.array(item).min(1).max(LIMITS.maxSetPerRule);

const argumentSpec = z.strictObject({
  type: z.enum(ARGUMENT_TYPES),
  required: z.boolean().exactOptional(),
});

const vocabularySchema = z.strictObject({
  tools: z
    .array(
      z.strictObject({
        id: name,
        arguments: z.record(z.string().min(1).max(LIMITS.maxName), argumentSpec),
      }),
    )
    .max(LIMITS.maxVocabulary),
  agentLabels: z.array(name).max(LIMITS.maxVocabulary),
  userRoles: z.array(name).max(LIMITS.maxVocabulary),
  branches: z.array(name).max(LIMITS.maxVocabulary).exactOptional(),
  storage: z
    .strictObject({
      datasets: z
        .array(
          z.strictObject({
            id: dbIdentifier,
            columns: z
              .array(z.strictObject({ name: dbIdentifier, dataClass: dataClass.exactOptional() }))
              .min(1)
              .max(LIMITS.maxVocabulary),
            dataClassColumn: dbIdentifier,
            branchColumn: dbIdentifier.exactOptional(),
          }),
        )
        .max(LIMITS.maxVocabulary),
      toolEffects: z
        .array(
          z.strictObject({
            tool: name,
            dataset: dbIdentifier,
            operation: z.enum(["read", "write", "delete"]),
            columns: z.array(dbIdentifier).max(LIMITS.maxVocabulary),
          }),
        )
        .max(LIMITS.maxVocabulary * 4),
    })
    .exactOptional(),
  network: z
    .strictObject({
      endpoints: z
        .array(
          z.strictObject({
            tool: name,
            id: name,
            host: hostSchema,
            port: portSchema,
            protocol: protocolSchema,
            zone: zoneSchema,
          }),
        )
        .max(LIMITS.maxVocabulary * 4),
    })
    .exactOptional(),
}) satisfies z.ZodType<IRVocabulary>;

const argumentConstraint = z.discriminatedUnion("op", [
  z.strictObject({ name, op: z.enum(["lte", "gte"]), value: z.int() }),
  z.strictObject({ name, op: z.literal("eq"), value: z.union([literal, z.int(), z.boolean()]) }),
  z.strictObject({
    name,
    op: z.literal("in"),
    value: z.union([
      z.array(literal).min(1).max(LIMITS.maxInValues),
      z.array(z.int()).min(1).max(LIMITS.maxInValues),
    ]),
  }),
]);

const intent = z.strictObject({
  effect: z.enum(["permit", "forbid"]),
  principalLabels: smallSet(name).exactOptional(),
  actions: z.array(z.enum(ACTIONS)).min(1).max(ACTIONS.length),
  resource: z.union([
    z.strictObject({ tool: name }),
    z.strictObject({ anyTool: z.literal(true) }),
    z.strictObject({ dataClass }),
    z.strictObject({ anyData: z.literal(true) }),
  ]),
  conditions: z
    .strictObject({
      branchMatchesOnBehalfOf: z.literal(true).exactOptional(),
      onBehalfOfRoles: smallSet(name).exactOptional(),
      branchIn: smallSet(name).exactOptional(),
      hourRange: z
        .strictObject({ from: z.int().min(0).max(23), to: z.int().min(1).max(24) })
        .exactOptional(),
      dataClassIn: smallSet(dataClass).exactOptional(),
      argumentConstraints: z
        .array(argumentConstraint)
        .min(1)
        .max(LIMITS.maxConstraints)
        .exactOptional(),
    })
    .exactOptional(),
});

const proposalSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("policies"),
    rules: z.array(intent).min(1).max(LIMITS.maxRules),
  }),
  z.strictObject({
    kind: z.literal("clarification"),
    questions: z
      .array(
        z
          .string()
          .min(1)
          .max(LIMITS.maxQuestionLength)
          .refine((value) => isSafeText(value, true)),
      )
      .min(1)
      .max(LIMITS.maxQuestions),
  }),
]) satisfies z.ZodType<CompileProposal>;

// --- Boundary helpers -----------------------------------------------------------------------

const PATH_FIELDS: ReadonlySet<string> = new Set([
  "actions",
  "agentLabels",
  "anyData",
  "anyTool",
  "argumentConstraints",
  "arguments",
  "branchColumn",
  "branchIn",
  "branchMatchesOnBehalfOf",
  "branches",
  "columns",
  "conditions",
  "dataClass",
  "dataClassColumn",
  "dataClassIn",
  "dataset",
  "datasets",
  "effect",
  "endpoints",
  "from",
  "host",
  "hourRange",
  "id",
  "kind",
  "name",
  "network",
  "onBehalfOfRoles",
  "op",
  "operation",
  "port",
  "principalLabels",
  "protocol",
  "questions",
  "required",
  "resource",
  "rules",
  "storage",
  "to",
  "tool",
  "toolEffects",
  "tools",
  "type",
  "userRoles",
  "value",
  "zone",
]);

type Issue = { readonly code: LiftErrorCode; readonly path: string };

function failure(issues: readonly Issue[]): LiftResult {
  const [first] = [...issues].sort(
    (left, right) =>
      compareCodeUnits(left.code, right.code) || compareCodeUnits(left.path, right.path),
  );
  return first === undefined
    ? { ok: false, code: "lift_error" }
    : { ok: false, code: first.code, path: first.path };
}

function parseBoundary<T>(
  schema: z.ZodType<T>,
  input: unknown,
  root: string,
  code: LiftErrorCode,
): { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issue: Issue } {
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return { ok: false, issue: { code, path: safePath(root, snapshot.path, PATH_FIELDS) } };
  }
  const parsed = schema.safeParse(snapshot.value);
  if (!parsed.success) {
    return {
      ok: false,
      issue: { code, path: safePath(root, parsed.error.issues[0]?.path ?? [], PATH_FIELDS) },
    };
  }
  return { ok: true, value: parsed.data };
}

function duplicates(values: readonly string[], path: string): Issue[] {
  const seen = new Set<string>();
  const issues: Issue[] = [];
  values.forEach((value, index) => {
    if (seen.has(value)) {
      issues.push({ code: "invalid_vocabulary", path: `${path}.${String(index)}` });
    }
    seen.add(value);
  });
  return issues;
}

/** Compiler parity: duplicates, conflicting argument types, schema identifiers, storage refs. */
function checkVocabulary(vocabulary: IRVocabulary): Issue[] {
  const issues = [
    ...duplicates(
      vocabulary.tools.map((tool) => tool.id),
      "vocabulary.tools",
    ),
    ...duplicates(vocabulary.agentLabels, "vocabulary.agentLabels"),
    ...duplicates(vocabulary.userRoles, "vocabulary.userRoles"),
    ...duplicates(vocabulary.branches ?? [], "vocabulary.branches"),
  ];
  const types = new Map<string, IRArgumentType>();
  vocabulary.tools.forEach((tool, index) => {
    for (const [argument, spec] of Object.entries(tool.arguments)) {
      const known = types.get(argument);
      if (known !== undefined && known !== spec.type) {
        issues.push({ code: "invalid_vocabulary", path: `vocabulary.tools.${String(index)}` });
      }
      types.set(argument, spec.type);
    }
  });
  const storage = vocabulary.storage;
  if (storage !== undefined) {
    issues.push(
      ...duplicates(
        storage.datasets.map((dataset) => dataset.id),
        "vocabulary.storage.datasets",
      ),
    );
    const tools = new Set(vocabulary.tools.map((tool) => tool.id));
    const datasets = new Set(storage.datasets.map((dataset) => dataset.id));
    storage.toolEffects.forEach((effect, index) => {
      if (!tools.has(effect.tool) || !datasets.has(effect.dataset)) {
        issues.push({
          code: "invalid_vocabulary",
          path: `vocabulary.storage.toolEffects.${String(index)}`,
        });
      }
    });
  }
  const network = vocabulary.network;
  if (network !== undefined) {
    const tools = new Set(vocabulary.tools.map((tool) => tool.id));
    const seen = new Set<string>();
    network.endpoints.forEach((endpoint, index) => {
      const key = `${endpoint.tool}\u0000${endpoint.id}`;
      if (!tools.has(endpoint.tool) || seen.has(key)) {
        issues.push({
          code: "invalid_vocabulary",
          path: `vocabulary.network.endpoints.${String(index)}`,
        });
      }
      seen.add(key);
    });
  }
  return issues;
}

// --- Compiler-parity semantic checks (check.ts) ---------------------------------------------

function constraintFits(type: IRArgumentType, constraint: ArgumentConstraint): boolean {
  switch (constraint.op) {
    case "lte":
    case "gte":
      return type === "long";
    case "eq":
      return (
        (type === "long" && typeof constraint.value === "number") ||
        (type === "string" && typeof constraint.value === "string") ||
        (type === "boolean" && typeof constraint.value === "boolean")
      );
    case "in": {
      const numeric = typeof constraint.value[0] === "number";
      return numeric ? type === "long" : type === "string";
    }
  }
}

function toTest(constraint: ArgumentConstraint): ArgumentTest {
  switch (constraint.op) {
    case "in":
      return { op: "in", values: constraint.value };
    case "eq":
      return { op: "eq", value: constraint.value };
    case "gte":
    case "lte":
      return { op: constraint.op, value: constraint.value };
  }
}

function checkIntent(rule: PolicyIntent, path: string, vocabulary: IRVocabulary): Issue[] {
  const issues: Issue[] = [];
  const unknown = (where: string) => issues.push({ code: "unknown_reference", path: where });
  const inconsistent = (where: string) => issues.push({ code: "inconsistent_intent", path: where });
  const labels = new Set(vocabulary.agentLabels);
  const roles = new Set(vocabulary.userRoles);
  const branches = new Set(vocabulary.branches ?? []);

  rule.principalLabels?.forEach((label, index) => {
    if (!labels.has(label)) {
      unknown(`${path}.principalLabels.${String(index)}`);
    }
  });
  const { resource } = rule;
  const tool =
    "tool" in resource ? vocabulary.tools.find((t) => t.id === resource.tool) : undefined;
  if ("tool" in resource && tool === undefined) {
    unknown(`${path}.resource.tool`);
  }
  const toolResource = "tool" in resource || "anyTool" in resource;
  const actionsFit = toolResource
    ? rule.actions.every((action) => action === "invokeTool")
    : rule.actions.every((action) => action !== "invokeTool");
  if (!actionsFit) {
    inconsistent(`${path}.actions`);
  }
  const conditions = rule.conditions;
  if (conditions === undefined) {
    return issues;
  }
  conditions.onBehalfOfRoles?.forEach((role, index) => {
    if (!roles.has(role)) {
      unknown(`${path}.conditions.onBehalfOfRoles.${String(index)}`);
    }
  });
  conditions.branchIn?.forEach((branch, index) => {
    if (!branches.has(branch)) {
      unknown(`${path}.conditions.branchIn.${String(index)}`);
    }
  });
  if (conditions.hourRange !== undefined && conditions.hourRange.from >= conditions.hourRange.to) {
    inconsistent(`${path}.conditions.hourRange`);
  }
  if (conditions.dataClassIn !== undefined && "dataClass" in resource) {
    inconsistent(`${path}.conditions.dataClassIn`);
  }
  const constraints = conditions.argumentConstraints;
  if (constraints === undefined) {
    return issues;
  }
  if (!("tool" in resource)) {
    inconsistent(`${path}.conditions.argumentConstraints`);
    return issues;
  }
  if (tool === undefined) {
    return issues;
  }
  constraints.forEach((constraint, index) => {
    const where = `${path}.conditions.argumentConstraints.${String(index)}`;
    const declared = tool.arguments[constraint.name];
    if (declared === undefined) {
      unknown(`${where}.name`);
    } else if (!constraintFits(declared.type, constraint)) {
      inconsistent(where);
    }
  });
  const byName = new Map<string, ArgumentTest[]>();
  for (const constraint of constraints) {
    byName.set(constraint.name, [...(byName.get(constraint.name) ?? []), toTest(constraint)]);
  }
  if ([...byName.values()].some(unsatisfiable)) {
    inconsistent(`${path}.conditions.argumentConstraints`);
  }
  return issues;
}

// --- IR construction ------------------------------------------------------------------------

const ACTION_MAP: Readonly<Record<(typeof ACTIONS)[number], IRAction>> = {
  invokeTool: "invoke",
  readData: "read",
  writeData: "write",
};

function liftTarget(resource: PolicyIntent["resource"]): TargetSelector {
  if ("tool" in resource) {
    return { kind: "tool", tool: resource.tool };
  }
  if ("anyTool" in resource) {
    return { kind: "any_tool" };
  }
  return "dataClass" in resource
    ? { kind: "data", dataClass: resource.dataClass }
    : { kind: "data" };
}

function liftRule(rule: PolicyIntent, vocabulary: IRVocabulary): IRRule {
  const conditions = rule.conditions ?? {};
  const atoms: Atom[] = [];
  const roles = sortedUniqueText(conditions.onBehalfOfRoles ?? []);
  const branchMatch = conditions.branchMatchesOnBehalfOf === true;
  // render.ts emits `context has onBehalfOf` for both; the IR states the precondition itself.
  if (roles.length > 0 || branchMatch) {
    atoms.push({ kind: "acting_for_user" });
  }
  if (roles.length > 0) {
    atoms.push({ kind: "actor_has_roles", roles });
  }
  if (branchMatch) {
    atoms.push({ kind: "target_branch_is_actor_branch" });
  }
  if (conditions.branchIn !== undefined) {
    atoms.push({ kind: "target_branch_in", branches: sortedUniqueText(conditions.branchIn) });
  }
  if (conditions.hourRange !== undefined) {
    atoms.push({
      kind: "request_hour_in",
      from: conditions.hourRange.from,
      to: conditions.hourRange.to,
    });
  }
  if (conditions.dataClassIn !== undefined) {
    atoms.push({ kind: "target_data_class_in", classes: [...conditions.dataClassIn] });
  }
  const { resource } = rule;
  if (conditions.argumentConstraints !== undefined && "tool" in resource) {
    const toolSpec = vocabulary.tools.find((tool) => tool.id === resource.tool)?.arguments;
    const byName = new Map<string, ArgumentTest[]>();
    for (const constraint of conditions.argumentConstraints) {
      byName.set(constraint.name, [...(byName.get(constraint.name) ?? []), toTest(constraint)]);
    }
    for (const [argument, tests] of byName) {
      // render.ts: a forbid on an argument the tool requires treats a missing one as a hit.
      const holds = rule.effect === "forbid" && toolSpec?.[argument]?.required === true;
      atoms.push({
        kind: "argument",
        name: argument,
        tests,
        whenAbsent: holds ? "holds" : "fails",
      });
    }
  }
  return buildRule({
    effect: rule.effect === "permit" ? "allow" : "deny",
    subject: { agentLabels: rule.principalLabels ?? [] },
    actions: rule.actions.map((action) => ACTION_MAP[action]),
    target: liftTarget(resource),
    condition: { kind: "all_of", of: atoms },
    obligations: [],
  });
}

function liftResources(vocabulary: IRVocabulary): ResourceDecl[] {
  const effects = vocabulary.storage?.toolEffects ?? [];
  const endpoints = vocabulary.network?.endpoints ?? [];
  const tools: ResourceDecl[] = vocabulary.tools.map((tool) => ({
    kind: "tool",
    id: tool.id,
    arguments: Object.entries(tool.arguments).map(([argument, spec]) => ({
      name: argument,
      type: spec.type,
      required: spec.required === true,
    })),
    effects: effects
      .filter((effect) => effect.tool === tool.id)
      .map((effect): DataEffect => ({
        dataset: effect.dataset,
        operation: effect.operation,
        columns: effect.columns,
      })),
    endpoints: endpoints
      .filter((endpoint) => endpoint.tool === tool.id)
      .map((endpoint) => ({
        id: endpoint.id,
        host: endpoint.host,
        port: endpoint.port,
        protocol: endpoint.protocol,
        zone: endpoint.zone,
      })),
  }));
  const datasets: ResourceDecl[] = (vocabulary.storage?.datasets ?? []).map((dataset) => ({
    kind: "dataset",
    id: dataset.id,
    columns: dataset.columns,
    dataClassColumn: dataset.dataClassColumn,
    ...(dataset.branchColumn === undefined ? {} : { branchColumn: dataset.branchColumn }),
  }));
  return [...tools, ...datasets];
}

/**
 * Proposal + vocabulary → canonical IR. Never throws; anything not convertible is
 * `{ ok: false, code }` with a value-free path.
 */
export function liftToIR(proposal: unknown, vocabulary: unknown): LiftResult {
  try {
    const parsedVocabulary = parseBoundary(
      vocabularySchema,
      vocabulary,
      "vocabulary",
      "invalid_vocabulary",
    );
    if (!parsedVocabulary.ok) {
      return failure([parsedVocabulary.issue]);
    }
    const context = parsedVocabulary.value;
    const vocabularyIssues = checkVocabulary(context);
    if (vocabularyIssues.length > 0) {
      return failure(vocabularyIssues);
    }

    // Compiler parity: argument names must be valid schema identifiers (the engine's rule).
    const resources = liftResources(context);
    try {
      buildAuthzSchemaV1(mergedArgumentSpec(resources));
    } catch {
      return { ok: false, code: "invalid_vocabulary", path: "vocabulary.tools" };
    }

    const parsedProposal = parseBoundary(proposalSchema, proposal, "proposal", "invalid_proposal");
    if (!parsedProposal.ok) {
      return failure([parsedProposal.issue]);
    }
    if (parsedProposal.value.kind === "clarification") {
      return { ok: false, code: "not_policies" };
    }
    const { rules } = parsedProposal.value;
    const intentIssues = rules.flatMap((rule, index) =>
      checkIntent(rule, `proposal.rules.${String(index)}`, context),
    );
    if (intentIssues.length > 0) {
      return failure(intentIssues);
    }

    const ir: SecurityPolicyIR = normalizeIR({
      version: "ir-v1",
      subjects: [
        ...context.agentLabels.map((id) => ({ kind: "agent_label" as const, id })),
        ...context.userRoles.map((id) => ({ kind: "user_role" as const, id })),
      ],
      resources,
      dataClasses: DATA_CLASSES.map((id) => ({ id })),
      branches: (context.branches ?? []).map((id) => ({ id })),
      rules: rules.map((rule) => liftRule(rule, context)),
    });
    // The result is checked like every other IR: storage bindings that do not resolve are a
    // vocabulary error; anything else would be a lift bug, and nothing unvalidated leaves.
    const validated = validateIR(ir);
    if (!validated.ok) {
      if (validated.path.includes(".endpoints")) {
        return { ok: false, code: "invalid_vocabulary", path: "vocabulary.network" };
      }
      return validated.path.startsWith("ir.resources")
        ? { ok: false, code: "invalid_vocabulary", path: "vocabulary.storage" }
        : { ok: false, code: "lift_error" };
    }
    return { ok: true, ir: validated.ir };
  } catch {
    return { ok: false, code: "lift_error" };
  }
}
