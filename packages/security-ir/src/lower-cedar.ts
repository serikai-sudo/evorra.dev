import { buildAuthzSchemaV1, type ToolArgumentsSpec } from "@mcpshield/policy-engine";

import { compareCodeUnits, deepFreeze, sortedUniqueNumbers, sortedUniqueText } from "./canonical";
import type {
  ArgumentTest,
  Atom,
  CedarBundle,
  Condition,
  IRAction,
  IRRule,
  Lowering,
  LoweringResult,
  SecurityPolicyIR,
  TargetSelector,
} from "./types";
import { conjuncts, mergedArgumentSpec, validateIR } from "./validate";

/**
 * IR → Cedar (authorization model v1). The output is byte-identical to policy-compiler's
 * render.ts for every IR lifted from a proposal: same condition order, same escaping, same
 * absence semantics, same ids. Fact bindings:
 * actor.* → context.onBehalfOf; target.branch → context.branch; target.dataClass →
 * context.dataClass (tools) or resource.dataClass (data); request.hour → context.hour;
 * argument.x → context.arguments.x.
 */

const CEDAR_ACTION: Readonly<Record<IRAction, string>> = {
  invoke: "invokeTool",
  read: "readData",
  write: "writeData",
};

/** Cedar string literal; control, bidi and invisible characters never reach this point. */
function cedarString(value: string): string {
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

function renderActions(actions: readonly IRAction[]): string {
  const sorted = sortedUniqueText(actions.map((action) => CEDAR_ACTION[action])).map(
    (action) => `Action::${cedarString(action)}`,
  );
  return sorted.length === 1 ? `action == ${sorted.join("")}` : `action in [${sorted.join(", ")}]`;
}

function renderTarget(target: TargetSelector): string {
  switch (target.kind) {
    case "tool":
      return `resource == Tool::${cedarString(target.tool)}`;
    case "any_tool":
      return "resource is Tool";
    case "data":
      return "resource is DataResource";
  }
}

const OP_ORDER: Readonly<Record<ArgumentTest["op"], number>> = { eq: 0, gte: 1, lte: 2, in: 3 };

function testValue(test: ArgumentTest): string {
  return test.op === "in" ? cedarSet(test.values) : cedarScalar(test.value);
}

/** render.ts order within one argument: op rank, then the rendered value in code units. */
function sortedTests(tests: readonly ArgumentTest[]): ArgumentTest[] {
  const unique = new Map<string, ArgumentTest>();
  for (const test of tests) {
    unique.set(`${String(OP_ORDER[test.op])}\u0000${testValue(test)}`, test);
  }
  return [...unique.entries()]
    .sort(([left], [right]) => compareCodeUnits(left, right))
    .map(([, test]) => test);
}

function renderTest(argument: string, test: ArgumentTest): string {
  switch (test.op) {
    case "lte":
      return `${argument} <= ${String(test.value)}`;
    case "gte":
      return `${argument} >= ${String(test.value)}`;
    case "eq":
      return `${argument} == ${cedarScalar(test.value)}`;
    case "in":
      return `${cedarSet(test.values)}.contains(${argument})`;
  }
}

type Bindings = {
  readonly merged: ToolArgumentsSpec;
  /** `context.dataClass` for tool rules, `resource.dataClass` for data rules. */
  readonly dataClassSource: string;
};

/** The conjunct lines of one atom (some atoms need several). */
function atomLines(atom: Atom, bindings: Bindings): string[] {
  switch (atom.kind) {
    case "acting_for_user":
      return ["context has onBehalfOf"];
    case "actor_has_roles":
      return [`context.onBehalfOf.roles.containsAll(${cedarSet(atom.roles)})`];
    case "target_branch_is_actor_branch":
      return ["context.onBehalfOf.branch == context.branch"];
    case "target_branch_in":
      return [`${cedarSet(atom.branches)}.contains(context.branch)`];
    case "request_hour_in":
      return [`context.hour >= ${String(atom.from)}`, `context.hour < ${String(atom.to)}`];
    case "target_data_class_in":
      return [`${cedarSet(atom.classes)}.contains(${bindings.dataClassSource})`];
    case "argument": {
      const reference = `context.arguments.${atom.name}`;
      const rendered = sortedTests(atom.tests).map((test) => renderTest(reference, test));
      const guard = `context.arguments has ${atom.name}`;
      if (bindings.merged[atom.name]?.required === true) {
        return rendered; // always present: the schema rejects a request without it
      }
      return atom.whenAbsent === "holds"
        ? [`(if ${guard} then ${rendered.join(" && ")} else true)`]
        : [guard, ...rendered];
    }
  }
}

/** A condition as one bare Cedar expression, without outer parentheses. */
function bare(condition: Condition, bindings: Bindings): string {
  switch (condition.kind) {
    case "all_of": {
      const parts = condition.of.map((child) => operand(child, bindings));
      return parts.length === 0 ? "true" : parts.join(" && ");
    }
    case "any_of":
      return condition.of.map((child) => operand(child, bindings)).join(" || ");
    case "not":
      // Always parenthesized: `!` binds tighter than `has`, `==`, `<=` and the method calls.
      return `!(${bare(condition.of, bindings)})`;
    default:
      return atomLines(condition, bindings).join(" && ");
  }
}

/** A condition inside a `&&` / `||` chain: compound forms are parenthesized. */
function operand(condition: Condition, bindings: Bindings): string {
  if (condition.kind === "not") {
    return bare(condition, bindings);
  }
  if (isAtom(condition)) {
    const lines = atomLines(condition, bindings);
    return lines.length === 1 ? (lines[0] ?? "true") : `(${lines.join(" && ")})`;
  }
  return `(${bare(condition, bindings)})`;
}

function isAtom(condition: Condition): condition is Atom {
  return condition.kind !== "all_of" && condition.kind !== "any_of" && condition.kind !== "not";
}

/** render.ts conjunct order; the canonical IR already sorts atoms by this rank. */
function conditionLines(rule: IRRule, bindings: Bindings): string[] {
  const lines = sortedUniqueText(rule.subject.agentLabels).map(
    (label) => `principal.labels.contains(${cedarString(label)})`,
  );
  const selectorClass =
    rule.target.kind === "data" && rule.target.dataClass !== undefined
      ? `resource.dataClass == ${cedarString(rule.target.dataClass)}`
      : undefined;
  let selectorEmitted = selectorClass === undefined;
  for (const condition of conjuncts(rule.condition)) {
    // The selector's class sits right after the hour window, before dataClassIn (render.ts).
    if (!selectorEmitted && !isEarlierThanSelector(condition)) {
      lines.push(selectorClass ?? "");
      selectorEmitted = true;
    }
    lines.push(
      ...(isAtom(condition) ? atomLines(condition, bindings) : [operand(condition, bindings)]),
    );
  }
  if (!selectorEmitted && selectorClass !== undefined) {
    lines.push(selectorClass);
  }
  return lines;
}

const BEFORE_SELECTOR: ReadonlySet<Condition["kind"]> = new Set([
  "acting_for_user",
  "actor_has_roles",
  "target_branch_is_actor_branch",
  "target_branch_in",
  "request_hour_in",
]);

function isEarlierThanSelector(condition: Condition): boolean {
  return BEFORE_SELECTOR.has(condition.kind);
}

function renderRule(rule: IRRule, merged: ToolArgumentsSpec): string {
  const effect = rule.effect === "allow" ? "permit" : "forbid";
  const head = `${effect} (\n  principal is Agent,\n  ${renderActions(rule.actions)},\n  ${renderTarget(rule.target)}\n)`;
  const bindings: Bindings = {
    merged,
    dataClassSource: rule.target.kind === "data" ? "resource.dataClass" : "context.dataClass",
  };
  const lines = conditionLines(rule, bindings);
  return lines.length === 0 ? `${head};` : `${head}\nwhen {\n  ${lines.join(" &&\n  ")}\n};`;
}

function lower(input: unknown): LoweringResult<CedarBundle> {
  try {
    const validated = validateIR(input);
    if (!validated.ok) {
      return { ok: false, code: "invalid_ir" };
    }
    const ir: SecurityPolicyIR = validated.ir;
    if (ir.rules.some((rule) => rule.obligations.length > 0)) {
      return { ok: false, code: "unsupported_obligation" };
    }
    const merged = mergedArgumentSpec(ir.resources);
    let schema: string;
    try {
      schema = buildAuthzSchemaV1(merged);
    } catch {
      return { ok: false, code: "schema_error" };
    }

    const rendered = ir.rules.map((rule) => ({ rule, text: renderRule(rule, merged) }));
    const policies: Record<string, string> = {};
    const idByText = new Map<string, string>();
    for (const effect of ["deny", "allow"] as const) {
      const prefix = effect === "allow" ? "permit" : "forbid";
      const texts = sortedUniqueText(
        rendered.filter((entry) => entry.rule.effect === effect).map((entry) => entry.text),
      );
      texts.forEach((text, index) => {
        const id = `${prefix}-${String(index + 1).padStart(4, "0")}`;
        policies[id] = text;
        idByText.set(text, id);
      });
    }
    const trace = rendered.map(({ rule, text }) => ({
      ruleId: rule.id,
      artifacts: [idByText.get(text) ?? ""],
    }));
    return deepFreeze({ ok: true, output: { policies, schema }, trace });
  } catch {
    return { ok: false, code: "lowering_error" };
  }
}

/** IR → Cedar policies + schema for policy-engine. */
export const cedarLowering: Lowering<CedarBundle> = Object.freeze({ layer: "cedar", lower });
