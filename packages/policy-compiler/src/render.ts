import type { PolicySet, ToolArgumentsSpec } from "@mcpshield/policy-engine";

import type { ArgumentConstraint, IntentResource, PolicyIntent } from "./types";

/**
 * Deterministic rendering of validated intents into Cedar. Identical input yields byte-identical
 * output regardless of rule, array or key order: every set is sorted (code-unit order for text,
 * numeric order for numbers) and de-duplicated before rendering, and rule ids are assigned from
 * the sorted rendered texts. Only check.ts-approved intents may be rendered.
 */

function compareCodeUnits(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

function sortedUniqueText(values: readonly string[]): string[] {
  return [...new Set(values)].sort(compareCodeUnits);
}

function sortedUniqueNumbers(values: readonly number[]): number[] {
  return [...new Set(values)].sort((left, right) => left - right);
}

/**
 * Cedar string literal. Control, bidi and invisible characters were rejected at the input
 * boundary, so escaping the backslash and the double quote is complete.
 */
export function cedarString(value: string): string {
  return `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

function cedarScalar(value: string | number | boolean): string {
  return typeof value === "string" ? cedarString(value) : String(value);
}

function cedarSet(values: readonly string[] | readonly number[]): string {
  const items =
    typeof values[0] === "number"
      ? sortedUniqueNumbers(
          values.filter((value): value is number => typeof value === "number"),
        ).map(String)
      : sortedUniqueText(values.filter((value): value is string => typeof value === "string")).map(
          cedarString,
        );
  return `[${items.join(", ")}]`;
}

function renderActions(actions: PolicyIntent["actions"]): string {
  const sorted = sortedUniqueText(actions).map((action) => `Action::${cedarString(action)}`);
  return sorted.length === 1 ? `action == ${sorted.join("")}` : `action in [${sorted.join(", ")}]`;
}

function renderResource(resource: IntentResource): string {
  if ("tool" in resource) {
    return `resource == Tool::${cedarString(resource.tool)}`;
  }
  return "anyTool" in resource ? "resource is Tool" : "resource is DataResource";
}

const OP_ORDER: Readonly<Record<ArgumentConstraint["op"], number>> = {
  eq: 0,
  gte: 1,
  lte: 2,
  in: 3,
};

function constraintKey(constraint: ArgumentConstraint): string {
  const value = constraint.op === "in" ? cedarSet(constraint.value) : cedarScalar(constraint.value);
  return `${constraint.name}\u0000${String(OP_ORDER[constraint.op])}\u0000${value}`;
}

/** `in` applies to scalar arguments only (check.ts rejects it on sets). */
function renderConstraint(constraint: ArgumentConstraint): string {
  const argument = `context.arguments.${constraint.name}`;
  switch (constraint.op) {
    case "lte":
      return `${argument} <= ${String(constraint.value)}`;
    case "gte":
      return `${argument} >= ${String(constraint.value)}`;
    case "eq":
      return `${argument} == ${cedarScalar(constraint.value)}`;
    case "in":
      return `${cedarSet(constraint.value)}.contains(${argument})`;
  }
}

/**
 * Argument constraints, grouped per argument in canonical order. Absence semantics:
 * - required in the merged schema: always present (Cedar validates the request), no guard;
 * - permit: a missing argument never satisfies a constraint (`has x && ...`);
 * - forbid on an argument the tool itself requires: a missing argument counts as a violation
 *   (`if has x then ... else true`). The merged schema cannot require it (other tools lack
 *   it), so without this a call that omits it would slip past the forbid.
 * - forbid on an argument optional for the tool: a missing argument does not trigger it.
 */
function renderArgumentConditions(
  constraints: readonly ArgumentConstraint[],
  effect: PolicyIntent["effect"],
  mergedSpec: ToolArgumentsSpec,
  toolSpec: ToolArgumentsSpec | undefined,
): string[] {
  const unique = new Map<string, ArgumentConstraint>();
  for (const constraint of constraints) {
    unique.set(constraintKey(constraint), constraint);
  }
  const groups = new Map<string, string[]>();
  for (const [, constraint] of [...unique.entries()].sort(([a], [b]) => compareCodeUnits(a, b))) {
    groups.set(constraint.name, [
      ...(groups.get(constraint.name) ?? []),
      renderConstraint(constraint),
    ]);
  }

  const lines: string[] = [];
  for (const [name, rendered] of groups) {
    const merged = mergedSpec[name];
    if (merged === undefined) {
      throw new Error("render: undeclared argument reached the renderer");
    }
    const guard = `context.arguments has ${name}`;
    if (merged.required === true) {
      lines.push(...rendered);
    } else if (effect === "forbid" && toolSpec?.[name]?.required === true) {
      lines.push(`(if ${guard} then ${rendered.join(" && ")} else true)`);
    } else {
      lines.push(guard, ...rendered);
    }
  }
  return lines;
}

/** Conditions in a fixed order; see the step 2.1 plan. */
function renderConditions(
  rule: PolicyIntent,
  mergedSpec: ToolArgumentsSpec,
  tools: ReadonlyMap<string, ToolArgumentsSpec>,
): string[] {
  const lines: string[] = [];
  for (const label of sortedUniqueText(rule.principalLabels ?? [])) {
    lines.push(`principal.labels.contains(${cedarString(label)})`);
  }

  const conditions = rule.conditions ?? {};
  const roles = sortedUniqueText(conditions.onBehalfOfRoles ?? []);
  const branchMatch = conditions.branchMatchesOnBehalfOf === true;
  if (roles.length > 0 || branchMatch) {
    lines.push("context has onBehalfOf");
  }
  if (roles.length > 0) {
    lines.push(`context.onBehalfOf.roles.containsAll(${cedarSet(roles)})`);
  }
  if (branchMatch) {
    lines.push("context.onBehalfOf.branch == context.branch");
  }
  if (conditions.branchIn !== undefined) {
    lines.push(`${cedarSet(conditions.branchIn)}.contains(context.branch)`);
  }
  if (conditions.hourRange !== undefined) {
    lines.push(`context.hour >= ${String(conditions.hourRange.from)}`);
    lines.push(`context.hour < ${String(conditions.hourRange.to)}`);
  }

  const { resource } = rule;
  if ("dataClass" in resource) {
    lines.push(`resource.dataClass == ${cedarString(resource.dataClass)}`);
  }
  if (conditions.dataClassIn !== undefined) {
    const target =
      "tool" in resource || "anyTool" in resource ? "context.dataClass" : "resource.dataClass";
    lines.push(`${cedarSet(conditions.dataClassIn)}.contains(${target})`);
  }
  if (conditions.argumentConstraints !== undefined) {
    const toolSpec = "tool" in resource ? tools.get(resource.tool) : undefined;
    lines.push(
      ...renderArgumentConditions(
        conditions.argumentConstraints,
        rule.effect,
        mergedSpec,
        toolSpec,
      ),
    );
  }
  return lines;
}

/** Renders one intent into the canonical text of exactly one static Cedar policy. */
export function renderRule(
  rule: PolicyIntent,
  mergedSpec: ToolArgumentsSpec,
  tools: ReadonlyMap<string, ToolArgumentsSpec>,
): string {
  const head = `${rule.effect} (\n  principal is Agent,\n  ${renderActions(rule.actions)},\n  ${renderResource(rule.resource)}\n)`;
  const conditions = renderConditions(rule, mergedSpec, tools);
  return conditions.length === 0
    ? `${head};`
    : `${head}\nwhen {\n  ${conditions.join(" &&\n  ")}\n};`;
}

/**
 * Renders the policy set. Ids: `forbid-NNNN` / `permit-NNNN`, numbered over the de-duplicated
 * rendered texts in code-unit order, so permuting the input never changes an id. Keys are
 * inserted in sorted order for byte-identical serialization.
 */
export function renderPolicySet(
  rules: readonly PolicyIntent[],
  mergedSpec: ToolArgumentsSpec,
  tools: ReadonlyMap<string, ToolArgumentsSpec>,
): PolicySet {
  const rendered = rules.map((rule) => ({
    effect: rule.effect,
    text: renderRule(rule, mergedSpec, tools),
  }));
  const policies: Record<string, string> = {};
  for (const effect of ["forbid", "permit"] as const) {
    const texts = sortedUniqueText(rendered.filter((r) => r.effect === effect).map((r) => r.text));
    texts.forEach((text, index) => {
      policies[`${effect}-${String(index + 1).padStart(4, "0")}`] = text;
    });
  }
  return policies;
}
