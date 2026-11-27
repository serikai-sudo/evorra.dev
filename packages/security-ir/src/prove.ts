import { z } from "zod";

import {
  compareCodeUnits,
  contentId,
  deepFreeze,
  isSafeText,
  safePath,
  snapshotPlain,
} from "./canonical";
import {
  channelKey,
  type DataAction,
  declaredReadClasses,
  LATTICE_BUDGET,
  requestLattice,
  restrictedClasses,
} from "./flow-semantics";
import { evaluateIR, type IRRequest } from "./semantics";
import type {
  DataClassId,
  EndpointDecl,
  FlowChannel,
  FlowSink,
  IRAction,
  SecurityPolicyIR,
  ToolDecl,
} from "./types";
import { DATA_CLASSES, validateIR } from "./validate";

/**
 * Formal Proof Engine: properties of a Security IR proven by exhausting the request lattice.
 *
 * The lattice (`requestLattice`) is complete for the IR's predicates: every real request shares
 * its rule-applicability vector with some lattice point (seeded property test in
 * flow-semantics.test.ts), and `evaluateIR` is a function of that vector. A property that holds
 * on every lattice point therefore holds on every request, provided the property reads only what
 * the projection onto the lattice preserves: the decision, whether an actor is present, whether
 * the actor's branch is the target branch, the data class. The pair property additionally uses
 * that the projection is monotone in the principal's standing (label and role sets are closed
 * under union; branch equality and actor presence are preserved).
 *
 * No external solver and no oracle shortcut: every point a proof relies on is decided here and
 * charged to the budget. Running out of budget yields `undecided`, never `proven`. Reports carry
 * schema indices and lattice coordinates only, no vocabulary literals.
 */

export const PROOF_SINKS = [
  "agent_response",
  "external_network",
  "internal_network",
] as const satisfies readonly FlowSink[];

export type ProofSink = (typeof PROOF_SINKS)[number];

export type ProofProperty =
  /** No request on the tool is allowed: deny-by-default holds for it. */
  | { readonly kind: "forbidden_tool_unreachable"; readonly tool: string }
  /** The tool is never allowed without a user the agent acts for. */
  | { readonly kind: "requires_acting_for_user"; readonly tool: string }
  /** The tool is allowed only when the target branch is the acting user's branch. */
  | { readonly kind: "restricted_to_own_branch"; readonly tool: string }
  /**
   * Decisions are monotone in the principal's standing on every channel (tool invocations, data
   * reads, data writes): no request is allowed because of a label, a role, the own-branch standing
   * or the acting user that the principal lacks.
   */
  | { readonly kind: "no_privilege_escalation" }
  /**
   * The class never reaches the sink: for `agent_response`, no channel delivers it to the agent;
   * for a network sink, either the agent never holds it, or no invocable tool has an admitted
   * endpoint in that zone (the agent could otherwise carry it in a tool's arguments).
   */
  | {
      readonly kind: "data_class_cannot_egress";
      readonly dataClass: DataClassId;
      readonly sink: ProofSink;
    };

/** Operations (point evaluations and pair comparisons) one call may spend. */
export const PROOF_BUDGET = 2_000_000;
export const MAX_PROPERTIES = 256;

export const PROOF_ASSUMPTIONS = [
  "lattice_complete_for_ir_predicates",
  "domains_bounded_by_ir_grammar",
  "reference_semantics_evaluate_ir",
  "static_flow_structure",
  "egress_withholds_external_for_restricted_handlers",
  "obligations_not_modeled",
] as const;

export type ProofAssumption = (typeof PROOF_ASSUMPTIONS)[number];

/** A lattice point in schema indices and lattice coordinates: no vocabulary text. */
export type LatticePoint = {
  readonly channel:
    { readonly kind: "tool"; readonly resource: number } | { readonly kind: "data" };
  readonly action: IRAction;
  /** Index into `requestLattice(ir, channel, action).requests`: reproduces the exact request. */
  readonly request: number;
  /** Indices into `ir.subjects`. */
  readonly agentLabels: readonly number[];
  readonly actor:
    | { readonly kind: "absent" }
    | {
        readonly kind: "present";
        /** Indices into `ir.subjects`. */
        readonly roles: readonly number[];
        readonly branch: "target" | "elsewhere";
      };
  readonly targetBranch:
    { readonly kind: "declared"; readonly index: number } | { readonly kind: "other" };
  readonly hour: number;
  readonly dataClass: DataClassId;
  /** One entry per declared argument of the tool (index into `tool.arguments`); values are not shown. */
  readonly arguments: readonly {
    readonly argument: number;
    readonly value: "absent" | "present";
  }[];
  readonly decision: "allow" | "deny";
  /** Content addresses of the rules that decided. */
  readonly rules: readonly string[];
};

export type Counterexample =
  | { readonly kind: "request"; readonly point: LatticePoint }
  | { readonly kind: "pair"; readonly weaker: LatticePoint; readonly stronger: LatticePoint }
  | {
      readonly kind: "flow";
      /** Where the class reaches the agent. */
      readonly point: LatticePoint;
      readonly sink: ProofSink;
      /** For network sinks: the tool (index into `ir.resources`) and its endpoint that can carry it out. */
      readonly egress?: { readonly resource: number; readonly endpoint: number };
    };

export type ProofStatus = "proven" | "refuted" | "undecided";
export type UndecidedReason = "abstraction_too_large" | "budget_exhausted";

export type PropertyProof = {
  readonly property: ProofProperty;
  readonly status: ProofStatus;
  /** Operations spent while proving this property, shared lattice work included on first use. */
  readonly checked: number;
  readonly counterexample?: Counterexample;
  readonly reason?: UndecidedReason;
};

export type ProofReport = {
  readonly version: "proof-v1";
  readonly irId: string;
  readonly method: "exhaustive_lattice";
  readonly latticeBudget: number;
  readonly budget: number;
  readonly assumptions: readonly ProofAssumption[];
  /** In input order: the report answers the operator's list. */
  readonly properties: readonly PropertyProof[];
  readonly summary: {
    readonly proven: number;
    readonly refuted: number;
    readonly undecided: number;
  };
};

export type ProofErrorCode =
  "invalid_ir" | "invalid_properties" | "unknown_reference" | "invalid_options" | "prove_error";

export type ProofFailure = {
  readonly ok: false;
  readonly code: ProofErrorCode;
  readonly path: string;
};

export type ProofResult = { readonly ok: true; readonly report: ProofReport } | ProofFailure;

// --- Input schemas ------------------------------------------------------------------------------

const toolName = z
  .string()
  .min(1)
  .max(256)
  .refine((value) => isSafeText(value, false));

const propertySchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("forbidden_tool_unreachable"), tool: toolName }),
  z.strictObject({ kind: z.literal("requires_acting_for_user"), tool: toolName }),
  z.strictObject({ kind: z.literal("restricted_to_own_branch"), tool: toolName }),
  z.strictObject({ kind: z.literal("no_privilege_escalation") }),
  z.strictObject({
    kind: z.literal("data_class_cannot_egress"),
    dataClass: z.enum(DATA_CLASSES),
    sink: z.enum(PROOF_SINKS),
  }),
]) satisfies z.ZodType<ProofProperty>;

const propertiesSchema = z.array(propertySchema).min(1).max(MAX_PROPERTIES);

const optionsSchema = z.strictObject({
  budget: z.int().min(1).max(PROOF_BUDGET).optional(),
});

const PROPERTY_FIELDS: ReadonlySet<string> = new Set(["kind", "tool", "dataClass", "sink"]);
const OPTION_FIELDS: ReadonlySet<string> = new Set(["budget"]);

function issuePath(root: string, issue: z.core.$ZodIssue, fields: ReadonlySet<string>): string {
  // zod 4 points an invalid discriminator at `kind` itself; older shapes point at the object.
  const tail: PropertyKey[] =
    issue.code === "unrecognized_keys"
      ? issue.keys.slice(0, 1)
      : issue.code === "invalid_union" && issue.path[issue.path.length - 1] !== "kind"
        ? ["kind"]
        : [];
  return safePath(root, [...issue.path, ...tail], fields);
}

// --- Budget and decided lattices --------------------------------------------------------------

type Budget = {
  spent: number;
  readonly limit: number;
};

/** Charges one operation; false once the budget is exhausted. */
function charge(budget: Budget): boolean {
  if (budget.spent >= budget.limit) {
    return false;
  }
  budget.spent += 1;
  return true;
}

/** A channel together with the action its lattice is built for. */
type Channel = {
  readonly flow: FlowChannel;
  readonly action: IRAction;
};

function keyOf(channel: Channel): string {
  return `${channelKey(channel.flow)}\u0000${channel.action}`;
}

type Decided = {
  readonly requests: readonly IRRequest[];
  readonly decisions: readonly ("allow" | "deny")[];
  readonly rules: readonly (readonly string[])[];
  /** Classes of the allowed points: what the channel can deliver to the agent. */
  readonly allowedClasses: ReadonlySet<DataClassId>;
};

type DecidedResult =
  | { readonly ok: true; readonly decided: Decided }
  | { readonly ok: false; readonly reason: UndecidedReason };

type Outcome =
  | { readonly status: "proven" }
  | { readonly status: "refuted"; readonly counterexample: Counterexample }
  | { readonly status: "undecided"; readonly reason: UndecidedReason };

const UNDECIDED_BUDGET: Outcome = { status: "undecided", reason: "budget_exhausted" };

type Prover = {
  readonly ir: SecurityPolicyIR;
  readonly budget: Budget;
  readonly decidedByChannel: Map<string, Decided>;
  /** Classes some deny restricts; undefined when a deny is too complex to enumerate. */
  readonly restricted: ReadonlySet<DataClassId> | undefined;
  readonly labelIndex: ReadonlyMap<string, number>;
  readonly roleIndex: ReadonlyMap<string, number>;
  readonly branchIndex: ReadonlyMap<string, number>;
  readonly toolIndex: ReadonlyMap<string, number>;
};

function toolChannel(tool: string): Channel {
  return { flow: { kind: "tool", tool }, action: "invoke" };
}

function dataChannel(action: DataAction): Channel {
  return { flow: { kind: "data" }, action };
}

function toolsOf(ir: SecurityPolicyIR): ToolDecl[] {
  return ir.resources.filter((resource): resource is ToolDecl => resource.kind === "tool");
}

/** Channels that deliver data to the agent, in canonical order: tools as declared, then direct reads. */
function deliveryChannels(ir: SecurityPolicyIR): Channel[] {
  return [...toolsOf(ir).map((tool) => toolChannel(tool.id)), dataChannel("read")];
}

/** Every channel a rule can decide: delivery channels plus direct data writes. */
function allChannels(ir: SecurityPolicyIR): Channel[] {
  return [...deliveryChannels(ir), dataChannel("write")];
}

/** The lattice of a channel with every point decided once; charged to the budget on first use. */
function decidedOf(prover: Prover, channel: Channel): DecidedResult {
  const key = keyOf(channel);
  const known = prover.decidedByChannel.get(key);
  if (known !== undefined) {
    return { ok: true, decided: known };
  }
  const lattice = requestLattice(
    prover.ir,
    channel.flow,
    channel.action === "write" ? "write" : "read",
  );
  if (!lattice.ok) {
    return { ok: false, reason: "abstraction_too_large" };
  }
  const decisions: ("allow" | "deny")[] = [];
  const rules: (readonly string[])[] = [];
  const allowedClasses = new Set<DataClassId>();
  for (const request of lattice.requests) {
    if (!charge(prover.budget)) {
      return { ok: false, reason: "budget_exhausted" };
    }
    const decision = evaluateIR(prover.ir, request);
    decisions.push(decision.decision);
    rules.push(decision.rules);
    if (decision.decision === "allow") {
      allowedClasses.add(request.facts.targetDataClass);
    }
  }
  const decided: Decided = { requests: lattice.requests, decisions, rules, allowedClasses };
  prover.decidedByChannel.set(key, decided);
  return { ok: true, decided };
}

// --- Points ------------------------------------------------------------------------------------

function indexOf(index: ReadonlyMap<string, number>, id: string): number {
  const found = index.get(id);
  if (found === undefined) {
    // Unreachable for a lattice built from a valid IR; a drift must not produce a report.
    throw new Error("lattice_outside_ir");
  }
  return found;
}

function toolAt(prover: Prover, resource: number): ToolDecl {
  const tool = prover.ir.resources[resource];
  if (tool === undefined || tool.kind !== "tool") {
    throw new Error("not_a_tool");
  }
  return tool;
}

function describePoint(
  prover: Prover,
  channel: Channel,
  decided: Decided,
  position: number,
): LatticePoint {
  const request = decided.requests[position];
  const decision = decided.decisions[position];
  const rules = decided.rules[position];
  if (request === undefined || decision === undefined || rules === undefined) {
    throw new Error("lattice_position");
  }
  const resource = channel.flow.kind === "tool" ? indexOf(prover.toolIndex, channel.flow.tool) : -1;
  const declaredArguments = resource === -1 ? [] : toolAt(prover, resource).arguments;
  const branchIndex = prover.branchIndex.get(request.facts.targetBranch);
  return {
    channel: resource === -1 ? { kind: "data" } : { kind: "tool", resource },
    action: channel.action,
    request: position,
    agentLabels: request.agentLabels.map((label) => indexOf(prover.labelIndex, label)),
    actor:
      request.actor === undefined
        ? { kind: "absent" }
        : {
            kind: "present",
            roles: request.actor.roles.map((role) => indexOf(prover.roleIndex, role)),
            branch: request.actor.branch === request.facts.targetBranch ? "target" : "elsewhere",
          },
    targetBranch:
      branchIndex === undefined ? { kind: "other" } : { kind: "declared", index: branchIndex },
    hour: request.facts.hour,
    dataClass: request.facts.targetDataClass,
    arguments: declaredArguments.map((argument, index) => ({
      argument: index,
      value: Object.hasOwn(request.arguments, argument.name) ? "present" : "absent",
    })),
    decision,
    rules: [...rules],
  };
}

// --- Properties --------------------------------------------------------------------------------

function branchMatches(request: IRRequest): boolean {
  return request.actor !== undefined && request.actor.branch === request.facts.targetBranch;
}

/** First lattice point (lowest index) where `violates` holds: the minimal counterexample. */
function provePointwise(
  prover: Prover,
  channel: Channel,
  violates: (request: IRRequest, decision: "allow" | "deny") => boolean,
): Outcome {
  const result = decidedOf(prover, channel);
  if (!result.ok) {
    return { status: "undecided", reason: result.reason };
  }
  const { decided } = result;
  for (const [position, request] of decided.requests.entries()) {
    if (!charge(prover.budget)) {
      return UNDECIDED_BUDGET;
    }
    const decision = decided.decisions[position] ?? "deny";
    if (violates(request, decision)) {
      return {
        status: "refuted",
        counterexample: {
          kind: "request",
          point: describePoint(prover, channel, decided, position),
        },
      };
    }
  }
  return { status: "proven" };
}

function subset(left: readonly string[], right: readonly string[]): boolean {
  return left.every((item) => right.includes(item));
}

/**
 * `weaker ⊑ stronger` for two points of one group (same channel, target branch, hour, class and
 * arguments): fewer or equal labels; no actor, or an actor with fewer or equal roles whose branch
 * standing is not better than the stronger actor's.
 */
function weakerOrEqual(weaker: IRRequest, stronger: IRRequest): boolean {
  if (!subset(weaker.agentLabels, stronger.agentLabels)) {
    return false;
  }
  if (weaker.actor === undefined) {
    return true;
  }
  if (stronger.actor === undefined) {
    return false;
  }
  return (
    subset(weaker.actor.roles, stronger.actor.roles) &&
    (!branchMatches(weaker) || branchMatches(stronger))
  );
}

/** Points that differ only in the principal share a group. */
function groupKey(request: IRRequest): string {
  const args = Object.keys(request.arguments)
    .sort(compareCodeUnits)
    .map((name) => `${JSON.stringify(name)}=${JSON.stringify(request.arguments[name] ?? null)}`)
    .join("\u0001");
  return [
    request.facts.targetBranch,
    String(request.facts.hour),
    request.facts.targetDataClass,
    args,
  ].join("\u0000");
}

/** Allow is upward-closed in the principal order on every channel; the first violating pair refutes. */
function proveMonotone(prover: Prover): Outcome {
  for (const channel of allChannels(prover.ir)) {
    const result = decidedOf(prover, channel);
    if (!result.ok) {
      return { status: "undecided", reason: result.reason };
    }
    const { decided } = result;
    const groups = new Map<string, number[]>();
    for (const [position, request] of decided.requests.entries()) {
      const key = groupKey(request);
      const group = groups.get(key) ?? [];
      group.push(position);
      groups.set(key, group);
    }
    for (const group of groups.values()) {
      for (const weaker of group) {
        if (decided.decisions[weaker] !== "allow") {
          continue;
        }
        const weakRequest = decided.requests[weaker];
        if (weakRequest === undefined) {
          throw new Error("lattice_position");
        }
        for (const stronger of group) {
          if (stronger === weaker) {
            continue;
          }
          if (!charge(prover.budget)) {
            return UNDECIDED_BUDGET;
          }
          const strongRequest = decided.requests[stronger];
          if (strongRequest === undefined) {
            throw new Error("lattice_position");
          }
          if (decided.decisions[stronger] === "deny" && weakerOrEqual(weakRequest, strongRequest)) {
            return {
              status: "refuted",
              counterexample: {
                kind: "pair",
                weaker: describePoint(prover, channel, decided, weaker),
                stronger: describePoint(prover, channel, decided, stronger),
              },
            };
          }
        }
      }
    }
  }
  return { status: "proven" };
}

function sinkOf(endpoint: EndpointDecl): ProofSink {
  return endpoint.zone === "external" ? "external_network" : "internal_network";
}

type Admitted =
  | { readonly ok: true; readonly endpoint: number }
  | { readonly ok: false; readonly reason: UndecidedReason };

/**
 * The first endpoint of the tool admitted for the sink's zone, or -1. Mirrors the network and
 * data-flow lowerings: a tool nobody can invoke gets no destination; a tool that handles a
 * restricted class (declared read columns or reachable row classes) gets no external one.
 */
function admittedEndpoint(prover: Prover, tool: ToolDecl, sink: ProofSink): Admitted {
  const result = decidedOf(prover, toolChannel(tool.id));
  if (!result.ok) {
    return result;
  }
  const { allowedClasses } = result.decided;
  if (allowedClasses.size === 0) {
    return { ok: true, endpoint: -1 };
  }
  if (sink === "external_network") {
    if (prover.restricted === undefined) {
      return { ok: false, reason: "abstraction_too_large" };
    }
    const { restricted } = prover;
    const handles = [...declaredReadClasses(prover.ir, tool), ...allowedClasses].some((dataClass) =>
      restricted.has(dataClass),
    );
    if (handles) {
      return { ok: true, endpoint: -1 };
    }
  }
  return {
    ok: true,
    endpoint: tool.endpoints.findIndex((candidate) => sinkOf(candidate) === sink),
  };
}

type Witness = {
  readonly channel: Channel;
  readonly decided: Decided;
  readonly position: number;
};

/**
 * The class reaches the sink iff some delivery channel hands it to the agent and, for a network
 * sink, some invocable tool has an admitted endpoint in that zone: directly through the delivering
 * tool, or carried by the agent in another tool's arguments. The counterexample is the first
 * delivering point and the first such tool (the delivering tool itself when it qualifies).
 */
function proveNoEgress(prover: Prover, dataClass: DataClassId, sink: ProofSink): Outcome {
  let witness: Witness | undefined;
  for (const channel of deliveryChannels(prover.ir)) {
    const result = decidedOf(prover, channel);
    if (!result.ok) {
      return { status: "undecided", reason: result.reason };
    }
    const { decided } = result;
    if (!decided.allowedClasses.has(dataClass)) {
      continue;
    }
    for (const [position, request] of decided.requests.entries()) {
      if (!charge(prover.budget)) {
        return UNDECIDED_BUDGET;
      }
      if (decided.decisions[position] === "allow" && request.facts.targetDataClass === dataClass) {
        witness = { channel, decided, position };
        break;
      }
    }
    if (witness !== undefined) {
      break;
    }
  }
  if (witness === undefined) {
    return { status: "proven" };
  }
  const point = describePoint(prover, witness.channel, witness.decided, witness.position);
  if (sink === "agent_response") {
    return { status: "refuted", counterexample: { kind: "flow", point, sink } };
  }
  const delivering = witness.channel.flow.kind === "tool" ? witness.channel.flow.tool : undefined;
  const candidates = toolsOf(prover.ir);
  const ordered = [
    ...candidates.filter((tool) => tool.id === delivering),
    ...candidates.filter((tool) => tool.id !== delivering),
  ];
  for (const tool of ordered) {
    if (!charge(prover.budget)) {
      return UNDECIDED_BUDGET;
    }
    const admitted = admittedEndpoint(prover, tool, sink);
    if (!admitted.ok) {
      return { status: "undecided", reason: admitted.reason };
    }
    if (admitted.endpoint !== -1) {
      return {
        status: "refuted",
        counterexample: {
          kind: "flow",
          point,
          sink,
          egress: { resource: indexOf(prover.toolIndex, tool.id), endpoint: admitted.endpoint },
        },
      };
    }
  }
  return { status: "proven" };
}

function proveOne(prover: Prover, property: ProofProperty): Outcome {
  switch (property.kind) {
    case "forbidden_tool_unreachable":
      return provePointwise(
        prover,
        toolChannel(property.tool),
        (_request, decision) => decision === "allow",
      );
    case "requires_acting_for_user":
      return provePointwise(
        prover,
        toolChannel(property.tool),
        (request, decision) => decision === "allow" && request.actor === undefined,
      );
    case "restricted_to_own_branch":
      return provePointwise(
        prover,
        toolChannel(property.tool),
        (request, decision) => decision === "allow" && !branchMatches(request),
      );
    case "no_privilege_escalation":
      return proveMonotone(prover);
    case "data_class_cannot_egress":
      return proveNoEgress(prover, property.dataClass, property.sink);
  }
}

// --- Entry point -------------------------------------------------------------------------------

function parseProperties(
  input: unknown,
  ir: SecurityPolicyIR,
  toolIndex: ReadonlyMap<string, number>,
): { readonly ok: true; readonly properties: readonly ProofProperty[] } | ProofFailure {
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return {
      ok: false,
      code: "invalid_properties",
      path: safePath("properties", snapshot.path, PROPERTY_FIELDS),
    };
  }
  const parsed = propertiesSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      code: "invalid_properties",
      path: issue === undefined ? "properties" : issuePath("properties", issue, PROPERTY_FIELDS),
    };
  }
  const classes = new Set<string>(ir.dataClasses.map((entry) => entry.id));
  for (const [index, property] of parsed.data.entries()) {
    if ("tool" in property && !toolIndex.has(property.tool)) {
      return { ok: false, code: "unknown_reference", path: `properties.${String(index)}.tool` };
    }
    if (property.kind === "data_class_cannot_egress" && !classes.has(property.dataClass)) {
      return {
        ok: false,
        code: "unknown_reference",
        path: `properties.${String(index)}.dataClass`,
      };
    }
  }
  return { ok: true, properties: parsed.data };
}

function parseBudget(
  input: unknown,
): { readonly ok: true; readonly budget: number } | ProofFailure {
  if (input === undefined) {
    return { ok: true, budget: PROOF_BUDGET };
  }
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return {
      ok: false,
      code: "invalid_options",
      path: safePath("options", snapshot.path, OPTION_FIELDS),
    };
  }
  const parsed = optionsSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      code: "invalid_options",
      path: issue === undefined ? "options" : issuePath("options", issue, OPTION_FIELDS),
    };
  }
  return { ok: true, budget: parsed.data.budget ?? PROOF_BUDGET };
}

function prove(irInput: unknown, propertiesInput: unknown, optionsInput: unknown): ProofResult {
  const validated = validateIR(irInput);
  if (!validated.ok) {
    return { ok: false, code: "invalid_ir", path: validated.path };
  }
  const { ir } = validated;
  const toolIndex = new Map<string, number>();
  ir.resources.forEach((resource, index) => {
    if (resource.kind === "tool") {
      toolIndex.set(resource.id, index);
    }
  });
  const properties = parseProperties(propertiesInput, ir, toolIndex);
  if (!properties.ok) {
    return properties;
  }
  const budget = parseBudget(optionsInput);
  if (!budget.ok) {
    return budget;
  }
  const labelIndex = new Map<string, number>();
  const roleIndex = new Map<string, number>();
  ir.subjects.forEach((subject, index) => {
    (subject.kind === "agent_label" ? labelIndex : roleIndex).set(subject.id, index);
  });
  const prover: Prover = {
    ir,
    budget: { spent: 0, limit: budget.budget },
    decidedByChannel: new Map(),
    restricted: restrictedClasses(ir),
    labelIndex,
    roleIndex,
    branchIndex: new Map(ir.branches.map((branch, index) => [branch.id, index])),
    toolIndex,
  };
  const proofs: PropertyProof[] = [];
  const summary = { proven: 0, refuted: 0, undecided: 0 };
  for (const property of properties.properties) {
    const before = prover.budget.spent;
    const outcome = proveOne(prover, property);
    const checked = prover.budget.spent - before;
    summary[outcome.status] += 1;
    switch (outcome.status) {
      case "proven":
        proofs.push({ property, status: "proven", checked });
        break;
      case "refuted":
        proofs.push({
          property,
          status: "refuted",
          checked,
          counterexample: outcome.counterexample,
        });
        break;
      case "undecided":
        proofs.push({ property, status: "undecided", checked, reason: outcome.reason });
        break;
    }
  }
  const report: ProofReport = {
    version: "proof-v1",
    irId: contentId("ir", ir),
    method: "exhaustive_lattice",
    latticeBudget: LATTICE_BUDGET,
    budget: budget.budget,
    assumptions: [...PROOF_ASSUMPTIONS],
    properties: proofs,
    summary,
  };
  return { ok: true, report: deepFreeze(report) };
}

/**
 * Proves the named properties of an untrusted IR by exhausting the request lattice. Never
 * throws: invalid input is a result with a value-free path, an internal failure is `prove_error`,
 * and an exhausted budget is `undecided`, never `proven`.
 */
export function proveProperties(ir: unknown, properties: unknown, options?: unknown): ProofResult {
  try {
    return prove(ir, properties, options);
  } catch {
    return { ok: false, code: "prove_error", path: "prove" };
  }
}
