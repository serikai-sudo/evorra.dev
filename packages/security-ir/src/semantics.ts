import type {
  ArgumentTest,
  Atom,
  Condition,
  DataClassId,
  IRAction,
  IRRule,
  SecurityPolicyIR,
} from "./types";

/**
 * Reference semantics of the IR, independent of every backend: deny-by-default, a matching
 * deny wins, otherwise a matching allow allows. Used to judge lowerings (a lowering is correct
 * when the backend decides what this function decides). Not an enforcement point.
 */

export type IRArgumentValue =
  string | number | boolean | readonly string[] | readonly number[] | readonly boolean[];

export type IRRequest = {
  readonly agentLabels: readonly string[];
  /** The human the agent acts for, when there is one. */
  readonly actor?: { readonly roles: readonly string[]; readonly branch: string };
  readonly action: IRAction;
  readonly target: { readonly kind: "tool"; readonly tool: string } | { readonly kind: "data" };
  /** Branch and data class of the data touched, and the hour of the request. */
  readonly facts: {
    readonly targetBranch: string;
    readonly targetDataClass: DataClassId;
    readonly hour: number;
  };
  readonly arguments: Readonly<Record<string, IRArgumentValue>>;
};

export type IRDecision = {
  readonly decision: "allow" | "deny";
  /** Ids of the rules that decided: matching denies on deny, matching allows on allow. */
  readonly rules: readonly string[];
};

function testHolds(test: ArgumentTest, value: IRArgumentValue): boolean {
  switch (test.op) {
    case "eq":
      return value === test.value;
    case "in":
      return (test.values as readonly (string | number)[]).some((item) => item === value);
    case "gte":
      return typeof value === "number" && value >= test.value;
    case "lte":
      return typeof value === "number" && value <= test.value;
  }
}

function atomHolds(atom: Atom, request: IRRequest): boolean {
  const { actor, facts } = request;
  switch (atom.kind) {
    case "acting_for_user":
      return actor !== undefined;
    case "actor_has_roles":
      return actor !== undefined && atom.roles.every((role) => actor.roles.includes(role));
    case "target_branch_is_actor_branch":
      return actor !== undefined && actor.branch === facts.targetBranch;
    case "target_branch_in":
      return atom.branches.includes(facts.targetBranch);
    case "request_hour_in":
      return facts.hour >= atom.from && facts.hour < atom.to;
    case "target_data_class_in":
      return atom.classes.includes(facts.targetDataClass);
    case "argument": {
      const value = Object.hasOwn(request.arguments, atom.name)
        ? request.arguments[atom.name]
        : undefined;
      return value === undefined
        ? atom.whenAbsent === "holds"
        : atom.tests.every((test) => testHolds(test, value));
    }
  }
}

/** Whether a condition holds for a request. */
export function conditionHolds(condition: Condition, request: IRRequest): boolean {
  return holds(condition, request);
}

/** Whether a rule applies to a request (subject, action, target and condition). */
export function ruleApplies(rule: IRRule, request: IRRequest): boolean {
  return applies(rule, request);
}

function holds(condition: Condition, request: IRRequest): boolean {
  switch (condition.kind) {
    case "all_of":
      return condition.of.every((child) => holds(child, request));
    case "any_of":
      return condition.of.some((child) => holds(child, request));
    case "not":
      return !holds(condition.of, request);
    default:
      return atomHolds(condition, request);
  }
}

function applies(rule: IRRule, request: IRRequest): boolean {
  if (!rule.subject.agentLabels.every((label) => request.agentLabels.includes(label))) {
    return false;
  }
  if (!rule.actions.includes(request.action)) {
    return false;
  }
  const { target } = rule;
  const reached =
    target.kind === "tool"
      ? request.target.kind === "tool" && request.target.tool === target.tool
      : target.kind === "any_tool"
        ? request.target.kind === "tool"
        : request.target.kind === "data" &&
          (target.dataClass === undefined || target.dataClass === request.facts.targetDataClass);
  return reached && holds(rule.condition, request);
}

/** Decides a request under the IR (canonical IR from validateIR or liftToIR). */
export function evaluateIR(ir: SecurityPolicyIR, request: IRRequest): IRDecision {
  const matching = ir.rules.filter((rule) => applies(rule, request));
  const denies = matching.filter((rule) => rule.effect === "deny").map((rule) => rule.id);
  if (denies.length > 0) {
    return { decision: "deny", rules: denies.sort() };
  }
  const allows = matching.filter((rule) => rule.effect === "allow").map((rule) => rule.id);
  return allows.length > 0
    ? { decision: "allow", rules: allows.sort() }
    : { decision: "deny", rules: [] };
}
