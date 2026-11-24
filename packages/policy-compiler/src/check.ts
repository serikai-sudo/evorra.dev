import type { ArgumentSpec, ArgumentType, ToolArgumentsSpec } from "@mcpshield/policy-engine";

import { diagnostic, type Parsed } from "./input";
import type { ArgumentConstraint, CompileDiagnostic, CompilerContext, PolicyIntent } from "./types";

/** Fixed messages: they never contain vocabulary entries, requirement text or argument values. */
const MESSAGES = {
  duplicateEntry: "duplicate vocabulary entry",
  conflictingArgument: "tool argument is declared with conflicting types across tools",
  unknownReference: "reference is not in the compiler vocabulary",
  actionMismatch: "action does not apply to the resource kind",
  constraintsNeedTool: "argument constraints require a { tool } resource",
  constraintType: "argument constraint does not match the declared argument type",
  contradictoryConstraints: "argument constraints on the same argument contradict each other",
  hourRange: "hour range must satisfy from < to",
  dataClassConflict: "dataClassIn cannot be combined with a { dataClass } resource",
} as const;

export type Vocabulary = {
  readonly tools: ReadonlyMap<string, ToolArgumentsSpec>;
  readonly labels: ReadonlySet<string>;
  readonly roles: ReadonlySet<string>;
  readonly branches: ReadonlySet<string>;
};

function duplicates(values: readonly string[], path: string): CompileDiagnostic[] {
  const seen = new Set<string>();
  const errors: CompileDiagnostic[] = [];
  values.forEach((value, index) => {
    if (seen.has(value)) {
      errors.push(diagnostic("invalid_input", MESSAGES.duplicateEntry, `${path}.${String(index)}`));
    }
    seen.add(value);
  });
  return errors;
}

/** Builds the lookup vocabulary; any duplicate entry is rejected (no silent merge). */
export function buildVocabulary(context: CompilerContext): Parsed<Vocabulary> {
  const errors = [
    ...duplicates(
      context.tools.map((tool) => tool.id),
      "context.tools",
    ),
    ...duplicates(context.agentLabels, "context.agentLabels"),
    ...duplicates(context.userRoles, "context.userRoles"),
    ...duplicates(context.branches ?? [], "context.branches"),
  ];
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      tools: new Map(context.tools.map((tool) => [tool.id, tool.arguments])),
      labels: new Set(context.agentLabels),
      roles: new Set(context.userRoles),
      branches: new Set(context.branches ?? []),
    },
  };
}

/**
 * Merges all tool argument declarations into the single closed `ToolArguments` record of the
 * v1 schema. A name must have one type everywhere. It is `required` only if every tool
 * declares and requires it; otherwise a legitimate call to another tool would be rejected.
 */
export function mergeToolArguments(context: CompilerContext): Parsed<ToolArgumentsSpec> {
  const types = new Map<string, ArgumentType>();
  const requiredBy = new Map<string, number>();
  const errors: CompileDiagnostic[] = [];
  context.tools.forEach((tool, index) => {
    for (const [argument, spec] of Object.entries(tool.arguments)) {
      const known = types.get(argument);
      if (known !== undefined && known !== spec.type) {
        errors.push(
          diagnostic(
            "invalid_input",
            MESSAGES.conflictingArgument,
            `context.tools.${String(index)}.arguments`,
          ),
        );
        continue;
      }
      types.set(argument, spec.type);
      if (spec.required === true) {
        requiredBy.set(argument, (requiredBy.get(argument) ?? 0) + 1);
      }
    }
  });
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  const merged: Record<string, ArgumentSpec> = {};
  for (const [argument, type] of [...types.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    merged[argument] =
      requiredBy.get(argument) === context.tools.length ? { type, required: true } : { type };
  }
  return { ok: true, value: merged };
}

function constraintFits(type: ArgumentType, constraint: ArgumentConstraint): boolean {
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
    // Scalars only. On a set argument "in" is ambiguous (every element vs. any element) and
    // each reading has a bypass: a subset check lets [] through and misses ["secret", "public"]
    // in a forbid. v1 rejects it instead of guessing.
    case "in": {
      const numeric = typeof constraint.value[0] === "number";
      return numeric ? type === "long" : type === "string";
    }
  }
}

/** True if no value can satisfy every constraint of one argument (eq, in and bounds intersected). */
function unsatisfiable(group: readonly ArgumentConstraint[]): boolean {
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
  for (const constraint of group) {
    switch (constraint.op) {
      case "gte":
        lower = Math.max(lower, constraint.value);
        break;
      case "lte":
        upper = Math.min(upper, constraint.value);
        break;
      case "eq":
        restrict([constraint.value]);
        break;
      case "in":
        restrict(constraint.value);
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

/** Constraints that can never hold together would make a forbid silently dead. */
function contradictory(constraints: readonly ArgumentConstraint[]): boolean {
  const byName = new Map<string, ArgumentConstraint[]>();
  for (const constraint of constraints) {
    byName.set(constraint.name, [...(byName.get(constraint.name) ?? []), constraint]);
  }
  return [...byName.values()].some(unsatisfiable);
}

function checkIntent(
  rule: PolicyIntent,
  path: string,
  vocabulary: Vocabulary,
): CompileDiagnostic[] {
  const errors: CompileDiagnostic[] = [];
  const unknown = (where: string): void => {
    errors.push(diagnostic("unknown_reference", MESSAGES.unknownReference, where));
  };
  const inconsistent = (message: string, where: string): void => {
    errors.push(diagnostic("inconsistent_intent", message, where));
  };

  rule.principalLabels?.forEach((label, index) => {
    if (!vocabulary.labels.has(label)) {
      unknown(`${path}.principalLabels.${String(index)}`);
    }
  });

  const { resource } = rule;
  const toolSpec = "tool" in resource ? vocabulary.tools.get(resource.tool) : undefined;
  if ("tool" in resource && toolSpec === undefined) {
    unknown(`${path}.resource.tool`);
  }

  // Cedar treats an inapplicable action/resource pair as a warning only: a forbid written like
  // that would pass validation and never fire.
  const toolResource = "tool" in resource || "anyTool" in resource;
  const actionsFit = toolResource
    ? rule.actions.every((action) => action === "invokeTool")
    : rule.actions.every((action) => action !== "invokeTool");
  if (!actionsFit) {
    inconsistent(MESSAGES.actionMismatch, `${path}.actions`);
  }

  const conditions = rule.conditions;
  if (conditions === undefined) {
    return errors;
  }
  conditions.onBehalfOfRoles?.forEach((role, index) => {
    if (!vocabulary.roles.has(role)) {
      unknown(`${path}.conditions.onBehalfOfRoles.${String(index)}`);
    }
  });
  conditions.branchIn?.forEach((branch, index) => {
    if (!vocabulary.branches.has(branch)) {
      unknown(`${path}.conditions.branchIn.${String(index)}`);
    }
  });
  if (conditions.hourRange !== undefined && conditions.hourRange.from >= conditions.hourRange.to) {
    inconsistent(MESSAGES.hourRange, `${path}.conditions.hourRange`);
  }
  if (conditions.dataClassIn !== undefined && "dataClass" in resource) {
    inconsistent(MESSAGES.dataClassConflict, `${path}.conditions.dataClassIn`);
  }

  const constraints = conditions.argumentConstraints;
  if (constraints === undefined) {
    return errors;
  }
  if (!("tool" in resource)) {
    inconsistent(MESSAGES.constraintsNeedTool, `${path}.conditions.argumentConstraints`);
    return errors;
  }
  if (toolSpec === undefined) {
    return errors;
  }
  constraints.forEach((constraint, index) => {
    const where = `${path}.conditions.argumentConstraints.${String(index)}`;
    const declared = toolSpec[constraint.name];
    if (declared === undefined) {
      unknown(`${where}.name`);
    } else if (!constraintFits(declared.type, constraint)) {
      inconsistent(MESSAGES.constraintType, where);
    }
  });
  if (contradictory(constraints)) {
    inconsistent(MESSAGES.contradictoryConstraints, `${path}.conditions.argumentConstraints`);
  }
  return errors;
}

/** Semantic check of every proposed rule against the vocabulary and the v1 model. */
export function checkIntents(
  rules: readonly PolicyIntent[],
  vocabulary: Vocabulary,
): CompileDiagnostic[] {
  return rules.flatMap((rule, index) =>
    checkIntent(rule, `proposal.rules.${String(index)}`, vocabulary),
  );
}
