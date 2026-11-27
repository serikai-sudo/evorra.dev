import { compareCodeUnits, sortedUniqueText } from "./canonical";
import { evaluateIR, type IRArgumentValue, type IRRequest } from "./semantics";
import type {
  ArgumentTest,
  Condition,
  DataClassId,
  EndpointDecl,
  FlowChannel,
  FlowSink,
  IRRule,
  SecurityPolicyIR,
  ToolDecl,
} from "./types";
import { DATA_CLASSES } from "./validate";

/**
 * Reference semantics for the network and data-flow layers, independent of their lowerings.
 * Every question ("can class C reach the agent through this tool?", "may this tool talk to
 * this destination?") is answered by `evaluateIR` over a finite request lattice that is
 * complete for the IR's predicates: hour windows and argument bounds are intervals and point
 * sets, so their boundary values cover every cell of the partition they induce; label sets and
 * role sets are closed under union; actors and branches take every shape a rule can distinguish. The lattice
 * has a budget; beyond it the oracle answers `undecided` and the check fails closed.
 */

export const LATTICE_BUDGET = 20_000;
const MAX_LABEL_SETS = 64;
/** Probe values that no vocabulary can contain (they fail isSafeText). */
const OTHER_BRANCH = "\u0000other-branch";
const OTHER_TEXT = "\u0000other";

export function channelKey(channel: FlowChannel): string {
  return channel.kind === "data" ? "data" : `tool\u0000${channel.tool}`;
}

export function toolsOf(ir: SecurityPolicyIR): ReadonlyMap<string, ToolDecl> {
  return new Map(
    ir.resources
      .filter((resource): resource is ToolDecl => resource.kind === "tool")
      .map((tool) => [tool.id, tool]),
  );
}

/** The action a lattice over the data channel is built for; the flow oracle reads only. */
export type DataAction = "read" | "write";

/** Rules that can decide a request on the channel (invoke on the tool; `dataAction` on data). */
export function coversChannel(
  rule: IRRule,
  channel: FlowChannel,
  dataAction: DataAction = "read",
): boolean {
  if (channel.kind === "data") {
    return rule.target.kind === "data" && rule.actions.includes(dataAction);
  }
  return (
    rule.actions.includes("invoke") &&
    (rule.target.kind === "any_tool" ||
      (rule.target.kind === "tool" && rule.target.tool === channel.tool))
  );
}

/**
 * Classes some deny restricts: the deny forbids the class in a circumstance where it does not
 * forbid some other class. Decided semantically: the condition is evaluated on the class fact
 * for every truth assignment of its other atoms (one variable per occurrence), so `not` and
 * `any_of` are handled; a deny that does not discriminate between classes (hours only, ...)
 * restricts nothing. `undefined` when a deny has too many other atoms to enumerate.
 */
export const MAX_INVISIBLE_ATOMS = 12;

export function restrictedClasses(ir: SecurityPolicyIR): ReadonlySet<DataClassId> | undefined {
  const result = new Set<DataClassId>();
  for (const rule of ir.rules) {
    const classes = classesRestrictedByDeny(rule);
    if (classes === undefined) {
      return undefined;
    }
    classes.forEach((dataClass) => result.add(dataClass));
  }
  return result;
}

function countInvisible(condition: Condition): number {
  switch (condition.kind) {
    case "all_of":
    case "any_of":
      return condition.of.reduce((sum, child) => sum + countInvisible(child), 0);
    case "not":
      return countInvisible(condition.of);
    case "target_data_class_in":
      return 0;
    default:
      return 1;
  }
}

/** The condition on a class, with the i-th invisible atom occurrence read from the assignment. */
function holdsUnderAssignment(
  condition: Condition,
  dataClass: DataClassId,
  assignment: number,
  cursor: { index: number },
): boolean {
  switch (condition.kind) {
    case "all_of": {
      // Evaluate every child so that the cursor advances identically on every path.
      let holds = true;
      for (const child of condition.of) {
        holds = holdsUnderAssignment(child, dataClass, assignment, cursor) && holds;
      }
      return holds;
    }
    case "any_of": {
      let holds = false;
      for (const child of condition.of) {
        holds = holdsUnderAssignment(child, dataClass, assignment, cursor) || holds;
      }
      return holds;
    }
    case "not":
      return !holdsUnderAssignment(condition.of, dataClass, assignment, cursor);
    case "target_data_class_in":
      return condition.classes.includes(dataClass);
    default: {
      const bit = (assignment >> cursor.index) & 1;
      cursor.index += 1;
      return bit === 1;
    }
  }
}

export function classesRestrictedByDeny(rule: IRRule): readonly DataClassId[] | undefined {
  if (rule.effect !== "deny") {
    return [];
  }
  const selector = rule.target.kind === "data" ? rule.target.dataClass : undefined;
  const invisible = countInvisible(rule.condition);
  if (invisible > MAX_INVISIBLE_ATOMS) {
    return undefined;
  }
  const assignments = 1 << invisible;
  // For each class: the set of assignments (as a bitmask over assignment indices) where the deny holds.
  const holdsOn = DATA_CLASSES.map((dataClass) => {
    const mask: boolean[] = [];
    for (let assignment = 0; assignment < assignments; assignment += 1) {
      mask.push(
        (selector === undefined || selector === dataClass) &&
          holdsUnderAssignment(rule.condition, dataClass, assignment, { index: 0 }),
      );
    }
    return mask;
  });
  const restricted: DataClassId[] = [];
  DATA_CLASSES.forEach((dataClass, classIndex) => {
    const own = holdsOn[classIndex] ?? [];
    const discriminates = own.some(
      (holds, assignment) => holds && holdsOn.some((other) => other[assignment] !== true),
    );
    if (discriminates) {
      restricted.push(dataClass);
    }
  });
  return restricted.sort(compareCodeUnits);
}

/** Deny rules that restrict a class, sorted. */
export function restrictingRules(ir: SecurityPolicyIR, label: DataClassId): string[] {
  return ir.rules
    .filter((rule) => (classesRestrictedByDeny(rule) ?? []).includes(label))
    .map((rule) => rule.id)
    .sort(compareCodeUnits);
}

/** Static classes of the columns a tool reads. */
export function declaredReadClasses(
  ir: SecurityPolicyIR,
  tool: ToolDecl,
): ReadonlySet<DataClassId> {
  const datasets = new Map(
    ir.resources
      .filter((resource) => resource.kind === "dataset")
      .map((dataset) => [dataset.id, dataset]),
  );
  const classes = new Set<DataClassId>();
  for (const effect of tool.effects) {
    if (effect.operation !== "read") {
      continue;
    }
    for (const column of datasets.get(effect.dataset)?.columns ?? []) {
      if (column.dataClass !== undefined && effect.columns.includes(column.name)) {
        classes.add(column.dataClass);
      }
    }
  }
  return classes;
}

// --- Request lattice ---------------------------------------------------------------------------

export type Lattice =
  | { readonly ok: true; readonly requests: readonly IRRequest[] }
  | { readonly ok: false; readonly reason: "abstraction_too_large" };

/** Role sets the relevant rules test, for the actor dimension of the lattice. */
function roleSets(rules: readonly IRRule[]): string[][] {
  const sets: string[][] = [];
  const visit = (condition: Condition): void => {
    switch (condition.kind) {
      case "all_of":
      case "any_of":
        condition.of.forEach(visit);
        return;
      case "not":
        visit(condition.of);
        return;
      case "actor_has_roles":
        sets.push([...condition.roles]);
        return;
      default:
        return;
    }
  };
  rules.forEach((rule) => {
    visit(rule.condition);
  });
  return sets;
}

function unionClosure(sets: readonly (readonly string[])[]): string[][] | undefined {
  const closure = new Map<string, string[]>([["", []]]);
  let frontier = [...closure.values()];
  while (frontier.length > 0) {
    const next: string[][] = [];
    for (const base of frontier) {
      for (const set of sets) {
        const union = sortedUniqueText([...base, ...set]);
        const key = union.join("\u0000");
        if (!closure.has(key)) {
          closure.set(key, union);
          next.push(union);
          if (closure.size > MAX_LABEL_SETS) {
            return undefined;
          }
        }
      }
    }
    frontier = next;
  }
  return [...closure.values()];
}

function hourBoundaries(rules: readonly IRRule[]): number[] {
  const hours = new Set([0, 12, 23]);
  const visit = (condition: Condition): void => {
    switch (condition.kind) {
      case "all_of":
      case "any_of":
        condition.of.forEach(visit);
        return;
      case "not":
        visit(condition.of);
        return;
      case "request_hour_in":
        for (const hour of [condition.from - 1, condition.from, condition.to - 1, condition.to]) {
          if (hour >= 0 && hour <= 23) {
            hours.add(hour);
          }
        }
        return;
      default:
        return;
    }
  };
  rules.forEach((rule) => {
    visit(rule.condition);
  });
  return [...hours].sort((a, b) => a - b);
}

type ArgumentAtom = Extract<Condition, { kind: "argument" }>;

function argumentAtoms(rules: readonly IRRule[]): ArgumentAtom[] {
  const atoms: ArgumentAtom[] = [];
  const visit = (condition: Condition): void => {
    switch (condition.kind) {
      case "all_of":
      case "any_of":
        condition.of.forEach(visit);
        return;
      case "not":
        visit(condition.of);
        return;
      case "argument":
        atoms.push(condition);
        return;
      default:
        return;
    }
  };
  rules.forEach((rule) => {
    visit(rule.condition);
  });
  return atoms;
}

function witnessValues(test: ArgumentTest): IRArgumentValue[] {
  switch (test.op) {
    case "eq":
      return [
        test.value,
        typeof test.value === "boolean"
          ? !test.value
          : typeof test.value === "number"
            ? test.value + 1
            : OTHER_TEXT,
      ];
    case "in": {
      const values: IRArgumentValue[] = [...test.values];
      values.push(typeof test.values[0] === "number" ? Number.MAX_SAFE_INTEGER : OTHER_TEXT);
      return values;
    }
    case "gte":
    case "lte":
      return [test.value - 1, test.value, test.value + 1];
  }
}

/** Per argument: every boundary value of every test on it, plus "absent" (undefined). */
function argumentValues(
  rules: readonly IRRule[],
  tool: ToolDecl,
): { readonly name: string; readonly values: readonly (IRArgumentValue | undefined)[] }[] {
  const required = new Set(
    tool.arguments.filter((argument) => argument.required).map((argument) => argument.name),
  );
  const byName = new Map<string, (IRArgumentValue | undefined)[]>();
  for (const atom of argumentAtoms(rules)) {
    // A required argument is never absent in a real request.
    const values = byName.get(atom.name) ?? (required.has(atom.name) ? [] : [undefined]);
    for (const test of atom.tests) {
      values.push(...witnessValues(test));
    }
    byName.set(atom.name, values);
  }
  // Required arguments that no rule constrains are always present with a neutral value.
  for (const argument of tool.arguments) {
    if (argument.required && !byName.has(argument.name)) {
      byName.set(argument.name, [
        argument.type === "long" ? 0 : argument.type === "boolean" ? false : OTHER_TEXT,
      ]);
    }
  }
  return [...byName.entries()]
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([argName, values]) => ({
      name: argName,
      values: [...new Map(values.map((value) => [JSON.stringify(value ?? null), value])).values()],
    }));
}

function argumentCombinations(
  dimensions: readonly {
    readonly name: string;
    readonly values: readonly (IRArgumentValue | undefined)[];
  }[],
): Record<string, IRArgumentValue>[] {
  let combos: Record<string, IRArgumentValue>[] = [{}];
  for (const dimension of dimensions) {
    const next: Record<string, IRArgumentValue>[] = [];
    for (const base of combos) {
      for (const value of dimension.values) {
        next.push(value === undefined ? { ...base } : { ...base, [dimension.name]: value });
      }
    }
    combos = next;
  }
  return combos;
}

/**
 * The complete finite abstraction of requests on a channel (see the module comment). On the data
 * channel the lattice is built for `dataAction` (the oracle's flows read; the proof engine also
 * proves writes).
 */
export function requestLattice(
  ir: SecurityPolicyIR,
  channel: FlowChannel,
  dataAction: DataAction = "read",
): Lattice {
  const tooLarge: Lattice = { ok: false, reason: "abstraction_too_large" };
  const relevant = ir.rules.filter((rule) => coversChannel(rule, channel, dataAction));
  const labelSets = unionClosure(relevant.map((rule) => rule.subject.agentLabels));
  // Every role set a rule tests, closed under union, so that each rule's role test can hold or
  // fail independently of the others'; the full set stands in for "has every role".
  const roleSetsClosed = unionClosure([
    ...roleSets(relevant),
    sortedUniqueText(
      ir.subjects.filter((subject) => subject.kind === "user_role").map((subject) => subject.id),
    ),
  ]);
  if (labelSets === undefined || roleSetsClosed === undefined) {
    return tooLarge;
  }
  const branches = [...ir.branches.map((branch) => branch.id), OTHER_BRANCH];
  const hours = hourBoundaries(relevant);
  const tool = channel.kind === "tool" ? toolsOf(ir).get(channel.tool) : undefined;
  if (channel.kind === "tool" && tool === undefined) {
    return { ok: true, requests: [] };
  }
  const dimensions = tool === undefined ? [] : argumentValues(relevant, tool);
  const comboCount = dimensions.reduce(
    (product, dimension) => product * dimension.values.length,
    1,
  );
  const actorShapes = 1 + roleSetsClosed.length * 2;
  const total =
    labelSets.length *
    actorShapes *
    branches.length *
    hours.length *
    DATA_CLASSES.length *
    comboCount;
  if (total > LATTICE_BUDGET) {
    return tooLarge;
  }
  const combos = argumentCombinations(dimensions);
  const requests: IRRequest[] = [];
  for (const agentLabels of labelSets) {
    for (const targetBranch of branches) {
      const elsewhere = OTHER_BRANCH === targetBranch ? "\u0000elsewhere" : OTHER_BRANCH;
      const actors = [
        undefined,
        ...roleSetsClosed.flatMap((roles) => [
          { roles, branch: targetBranch },
          { roles, branch: elsewhere },
        ]),
      ];
      for (const actor of actors) {
        for (const hour of hours) {
          for (const targetDataClass of DATA_CLASSES) {
            for (const args of combos) {
              requests.push({
                agentLabels,
                ...(actor === undefined ? {} : { actor }),
                action: channel.kind === "tool" ? "invoke" : dataAction,
                target:
                  channel.kind === "tool" ? { kind: "tool", tool: channel.tool } : { kind: "data" },
                facts: { targetBranch, targetDataClass, hour },
                arguments: args,
              });
            }
          }
        }
      }
    }
  }
  return { ok: true, requests };
}

// --- Oracle -------------------------------------------------------------------------------------

export type Reach =
  | { readonly ok: true; readonly labels: ReadonlySet<DataClassId> }
  | { readonly ok: false; readonly reason: "abstraction_too_large" };

function reachOnLattice(ir: SecurityPolicyIR, lattice: Lattice): Reach {
  if (!lattice.ok) {
    return lattice;
  }
  const labels = new Set<DataClassId>();
  for (const request of lattice.requests) {
    if (
      !labels.has(request.facts.targetDataClass) &&
      evaluateIR(ir, request).decision === "allow"
    ) {
      labels.add(request.facts.targetDataClass);
    }
  }
  return { ok: true, labels };
}

/** Classes with which the IR allows at least one request on the channel. */
export function reachableLabels(ir: SecurityPolicyIR, channel: FlowChannel): Reach {
  return reachOnLattice(ir, requestLattice(ir, channel));
}

export type FlowQuestion = {
  readonly label: DataClassId;
  readonly sink: FlowSink;
  readonly via: FlowChannel;
};

export type FlowVerdict =
  | { readonly decision: "allow" }
  | {
      readonly decision: "deny";
      readonly reason:
        | "not_reachable"
        | "no_endpoint"
        | "restricted_class"
        | "digest_only"
        | "unknown_tool"
        | "not_invocable";
    }
  | { readonly decision: "undecided"; readonly reason: "abstraction_too_large" };

export type EgressVerdict =
  | { readonly decision: "allow" }
  | {
      readonly decision: "deny";
      readonly reason: "unknown_tool" | "unknown_endpoint" | "restricted_class" | "not_allowed";
    };

export type FlowOracle = {
  /** The request lattice of a channel (memoized). */
  readonly lattice: (channel: FlowChannel) => Lattice;
  readonly reach: (channel: FlowChannel) => Reach;
  readonly invocable: (tool: string) => boolean | undefined;
  /** Restricted classes the tool reads (declared column classes and reachable row classes). */
  readonly restrictedClassesHandled: (tool: string) => ReadonlySet<DataClassId> | undefined;
  /** The tool reads a restricted class (declared column class or reachable row class). */
  readonly handlesRestrictedClass: (tool: string) => boolean | undefined;
  readonly egress: (request: IRRequest, endpoint: string) => EgressVerdict;
  /** Endpoint ids of the request's tool that the IR admits for this request (one evaluation). */
  readonly egressSet: (request: IRRequest) => ReadonlySet<string> | undefined;
  readonly flow: (question: FlowQuestion) => FlowVerdict;
};

function zoneSink(endpoint: EndpointDecl): FlowSink {
  return endpoint.zone === "external" ? "external_network" : "internal_network";
}

/** The oracle for one IR; reachability is computed once per channel. */
export function createFlowOracle(ir: SecurityPolicyIR): FlowOracle {
  const tools = toolsOf(ir);
  const restricted = restrictedClasses(ir);
  const lattices = new Map<string, Lattice>();
  const lattice = (channel: FlowChannel): Lattice => {
    const key = channelKey(channel);
    const known = lattices.get(key);
    if (known !== undefined) {
      return known;
    }
    const computed = requestLattice(ir, channel);
    lattices.set(key, computed);
    return computed;
  };
  const reaches = new Map<string, Reach>();
  const reach = (channel: FlowChannel): Reach => {
    const key = channelKey(channel);
    const known = reaches.get(key);
    if (known !== undefined) {
      return known;
    }
    const computed = reachOnLattice(ir, lattice(channel));
    reaches.set(key, computed);
    return computed;
  };
  const invocable = (toolId: string): boolean | undefined => {
    const result = reach({ kind: "tool", tool: toolId });
    return result.ok ? result.labels.size > 0 : undefined;
  };
  const restrictedClassesHandled = (toolId: string): ReadonlySet<DataClassId> | undefined => {
    const tool = tools.get(toolId);
    if (tool === undefined) {
      return new Set();
    }
    const result = reach({ kind: "tool", tool: toolId });
    if (!result.ok || restricted === undefined) {
      return undefined;
    }
    return new Set(
      [...declaredReadClasses(ir, tool), ...result.labels].filter((dataClass) =>
        restricted.has(dataClass),
      ),
    );
  };
  const handlesRestrictedClass = (toolId: string): boolean | undefined => {
    const handled = restrictedClassesHandled(toolId);
    return handled === undefined ? undefined : handled.size > 0;
  };
  const egressSet = (request: IRRequest): ReadonlySet<string> | undefined => {
    if (request.target.kind !== "tool") {
      return new Set();
    }
    const tool = tools.get(request.target.tool);
    if (tool === undefined) {
      return new Set();
    }
    const handles = handlesRestrictedClass(tool.id);
    if (handles === undefined) {
      return undefined;
    }
    if (evaluateIR(ir, request).decision !== "allow") {
      return new Set();
    }
    return new Set(
      tool.endpoints
        .filter((endpoint) => !(endpoint.zone === "external" && handles))
        .map((endpoint) => endpoint.id),
    );
  };
  /** Whether the label reaches the agent through a channel other than the given tool. */
  const reachableElsewhere = (label: DataClassId, except: string): boolean | undefined => {
    const channels: FlowChannel[] = [
      { kind: "data" },
      ...[...tools.keys()]
        .filter((id) => id !== except)
        .map((tool) => ({ kind: "tool" as const, tool })),
    ];
    let undecided = false;
    for (const channel of channels) {
      const result = reach(channel);
      if (!result.ok) {
        undecided = true;
      } else if (result.labels.has(label)) {
        return true;
      }
    }
    return undecided ? undefined : false;
  };

  return {
    lattice,
    reach,
    invocable,
    restrictedClassesHandled,
    handlesRestrictedClass,
    egressSet,
    egress: (request, endpointId) => {
      if (request.target.kind !== "tool") {
        return { decision: "deny", reason: "unknown_tool" };
      }
      const tool = tools.get(request.target.tool);
      if (tool === undefined) {
        return { decision: "deny", reason: "unknown_tool" };
      }
      const endpoint = tool.endpoints.find((candidate) => candidate.id === endpointId);
      if (endpoint === undefined) {
        return { decision: "deny", reason: "unknown_endpoint" };
      }
      if (endpoint.zone === "external" && handlesRestrictedClass(tool.id) !== false) {
        return { decision: "deny", reason: "restricted_class" };
      }
      return evaluateIR(ir, request).decision === "allow"
        ? { decision: "allow" }
        : { decision: "deny", reason: "not_allowed" };
    },
    flow: ({ label, sink, via }) => {
      if (sink === "audit_log") {
        return { decision: "deny", reason: "digest_only" };
      }
      const tool = via.kind === "tool" ? tools.get(via.tool) : undefined;
      if (via.kind === "tool" && tool === undefined) {
        return { decision: "deny", reason: "unknown_tool" };
      }
      if (sink === "other_tool") {
        if (tool === undefined) {
          return { decision: "deny", reason: "unknown_tool" };
        }
        const open = invocable(tool.id);
        const elsewhere = reachableElsewhere(label, tool.id);
        if (open === undefined || elsewhere === undefined) {
          return { decision: "undecided", reason: "abstraction_too_large" };
        }
        if (!open) {
          return { decision: "deny", reason: "not_invocable" };
        }
        return elsewhere ? { decision: "allow" } : { decision: "deny", reason: "not_reachable" };
      }
      const result = reach(via);
      if (!result.ok) {
        return { decision: "undecided", reason: "abstraction_too_large" };
      }
      if (!result.labels.has(label)) {
        return { decision: "deny", reason: "not_reachable" };
      }
      if (sink === "agent_response") {
        return { decision: "allow" };
      }
      if (tool === undefined) {
        return { decision: "deny", reason: "no_endpoint" };
      }
      if (!tool.endpoints.some((endpoint) => zoneSink(endpoint) === sink)) {
        return { decision: "deny", reason: "no_endpoint" };
      }
      if (sink === "external_network") {
        const handles = handlesRestrictedClass(tool.id);
        if (handles === undefined) {
          return { decision: "undecided", reason: "abstraction_too_large" };
        }
        if (handles) {
          return { decision: "deny", reason: "restricted_class" };
        }
      }
      return { decision: "allow" };
    },
  };
}
