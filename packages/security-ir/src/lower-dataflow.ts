import { compareCodeUnits, deepFreeze, sortedUniqueCanonical, sortedUniqueText } from "./canonical";
import {
  classesRestrictedByDeny,
  coversChannel,
  declaredReadClasses,
  restrictedClasses,
  toolsOf,
} from "./flow-semantics";
import type {
  Condition,
  DataClassId,
  DataFlow,
  DataFlowPolicySpec,
  FlowChannel,
  FlowSink,
  IRRule,
  LayerEnforcement,
  Lowering,
  LoweringResult,
  SecurityPolicyIR,
  ToolDecl,
} from "./types";
import { DATA_CLASSES, validateIR } from "./validate";

/**
 * IR → data-flow policy: taint labels (the data classes) and the admissible flows of each label
 * into each sink, deny-by-default. A label flows through a channel when the IR allows at least
 * one request on that channel with that class; the lowering decides this by projecting every
 * condition onto the class fact by polarity (an allow's other atoms are satisfiable by some
 * request → `true`; a deny's → `false`, and a labeled deny spares agents without the label).
 * The flow oracle (`flow-semantics.ts`) answers the same question by evaluating the IR over a
 * request lattice; tests hold the two to agree.
 */

export const FLOW_SINKS: readonly {
  readonly sink: FlowSink;
  readonly contents: "data" | "digest";
}[] = [
  { sink: "agent_response", contents: "data" },
  { sink: "audit_log", contents: "digest" },
  { sink: "external_network", contents: "data" },
  { sink: "internal_network", contents: "data" },
  { sink: "other_tool", contents: "data" },
];

type Polarity = "over" | "under";

/** The condition restricted to the class fact; invisible atoms resolve by polarity. */
function holdsForClass(condition: Condition, dataClass: DataClassId, polarity: Polarity): boolean {
  switch (condition.kind) {
    case "all_of":
      return condition.of.every((child) => holdsForClass(child, dataClass, polarity));
    case "any_of":
      return condition.of.some((child) => holdsForClass(child, dataClass, polarity));
    case "not":
      return !holdsForClass(condition.of, dataClass, polarity === "over" ? "under" : "over");
    case "target_data_class_in":
      return condition.classes.includes(dataClass);
    default:
      return polarity === "over";
  }
}

function selectorAdmits(rule: IRRule, channel: FlowChannel, dataClass: DataClassId): boolean {
  return (
    channel.kind === "tool" ||
    rule.target.kind !== "data" ||
    rule.target.dataClass === undefined ||
    rule.target.dataClass === dataClass
  );
}

/**
 * Allow rules on the channel that can deliver the class: the allow admits the class, and no deny
 * certainly blocks every request the allow permits. A deny blocks them all only when its labels
 * are a subset of the allow's (every agent the allow accepts, the deny also matches) and its
 * condition holds under under-approximation (atoms the projection cannot see count as false).
 */
function admittingAllows(
  ir: SecurityPolicyIR,
  channel: FlowChannel,
  dataClass: DataClassId,
): IRRule[] {
  const relevant = ir.rules.filter((rule) => coversChannel(rule, channel));
  const denies = relevant.filter(
    (rule) =>
      rule.effect === "deny" &&
      selectorAdmits(rule, channel, dataClass) &&
      holdsForClass(rule.condition, dataClass, "under"),
  );
  return relevant.filter(
    (rule) =>
      rule.effect === "allow" &&
      selectorAdmits(rule, channel, dataClass) &&
      holdsForClass(rule.condition, dataClass, "over") &&
      !denies.some((deny) =>
        deny.subject.agentLabels.every((label) => rule.subject.agentLabels.includes(label)),
      ),
  );
}

/** Classes a channel can deliver, by polarity projection (the lowering's own method). */
export function projectedReach(
  ir: SecurityPolicyIR,
  channel: FlowChannel,
): ReadonlySet<DataClassId> {
  return new Set(
    DATA_CLASSES.filter((dataClass) => admittingAllows(ir, channel, dataClass).length > 0),
  );
}

/** Ids of the allow rules that deliver the class on the channel (the flow's sources). */
function allowsFor(ir: SecurityPolicyIR, channel: FlowChannel, dataClass: DataClassId): string[] {
  return admittingAllows(ir, channel, dataClass)
    .map((rule) => rule.id)
    .sort(compareCodeUnits);
}

/** The tool reads a restricted class: a declared column class or a reachable row class. */
export function handlesRestrictedClassProjected(
  ir: SecurityPolicyIR,
  tool: ToolDecl,
  restricted: ReadonlySet<DataClassId>,
): boolean {
  if ([...declaredReadClasses(ir, tool)].some((dataClass) => restricted.has(dataClass))) {
    return true;
  }
  return [...projectedReach(ir, { kind: "tool", tool: tool.id })].some((label) =>
    restricted.has(label),
  );
}

export function isInvocableProjected(ir: SecurityPolicyIR, tool: string): boolean {
  return projectedReach(ir, { kind: "tool", tool }).size > 0;
}

function lowerValid(ir: SecurityPolicyIR): LoweringResult<DataFlowPolicySpec> {
  if (ir.rules.some((rule) => rule.obligations.length > 0)) {
    return { ok: false, code: "unsupported_obligation" };
  }
  const restricted = restrictedClasses(ir);
  if (restricted === undefined) {
    return { ok: false, code: "unsupported_construct" };
  }
  const tools = [...toolsOf(ir).values()];
  const reachByChannel = new Map<string, ReadonlySet<DataClassId>>();
  const channels: FlowChannel[] = [
    { kind: "data" },
    ...tools.map((tool) => ({ kind: "tool" as const, tool: tool.id })),
  ];
  for (const channel of channels) {
    reachByChannel.set(JSON.stringify(channel), projectedReach(ir, channel));
  }
  const reachOf = (channel: FlowChannel): ReadonlySet<DataClassId> =>
    reachByChannel.get(JSON.stringify(channel)) ?? new Set();

  const flows: DataFlow[] = [];
  for (const channel of channels) {
    const tool = channel.kind === "tool" ? tools.find((t) => t.id === channel.tool) : undefined;
    for (const label of reachOf(channel)) {
      const sources = allowsFor(ir, channel, label);
      flows.push({ label, sink: "agent_response", via: channel, sources });
      if (tool === undefined) {
        continue;
      }
      const zones = new Set(tool.endpoints.map((endpoint) => endpoint.zone));
      if (zones.has("loopback") || zones.has("internal")) {
        flows.push({ label, sink: "internal_network", via: channel, sources });
      }
      if (zones.has("external") && !handlesRestrictedClassProjected(ir, tool, restricted)) {
        flows.push({ label, sink: "external_network", via: channel, sources });
      }
    }
  }
  // The agent may hand what it received to every tool it can invoke.
  for (const receiver of tools) {
    const receiverChannel: FlowChannel = { kind: "tool", tool: receiver.id };
    if (reachOf(receiverChannel).size === 0) {
      continue;
    }
    const labels = new Set<DataClassId>();
    for (const channel of channels) {
      if (channel.kind === "tool" && channel.tool === receiver.id) {
        continue;
      }
      reachOf(channel).forEach((label) => labels.add(label));
    }
    for (const label of labels) {
      flows.push({
        label,
        sink: "other_tool",
        via: receiverChannel,
        sources: ir.rules
          .filter((rule) => rule.effect === "allow" && coversChannel(rule, receiverChannel))
          .map((rule) => rule.id)
          .sort(compareCodeUnits),
      });
    }
  }

  const spec: DataFlowPolicySpec = {
    version: "flow-v1",
    defaultAction: "deny",
    labels: sortedUniqueText(ir.dataClasses.map((entry) => entry.id)).filter(
      (label): label is DataClassId => DATA_CLASSES.some((known) => known === label),
    ),
    sinks: FLOW_SINKS,
    flows: sortedUniqueCanonical(flows),
  };
  const artifacts = new Map<string, string[]>(ir.rules.map((rule) => [rule.id, []]));
  spec.flows.forEach((flow, index) => {
    flow.sources.forEach((source) => artifacts.get(source)?.push(`flows[${String(index)}]`));
  });
  // Denies that restrict a class are realized by the flows that are absent.
  for (const rule of ir.rules) {
    if ((classesRestrictedByDeny(rule) ?? []).length > 0) {
      artifacts.get(rule.id)?.push("defaultAction");
    }
  }
  return deepFreeze({
    ok: true,
    output: spec,
    trace: [...artifacts.entries()]
      .sort(([left], [right]) => compareCodeUnits(left, right))
      .map(([ruleId, list]) => ({ ruleId, artifacts: list })),
  });
}

/** How the data-flow layer enforces a rule: it is exact on labels, so never `partial`. */
export function dataFlowEnforcement(rule: IRRule, ir: SecurityPolicyIR): LayerEnforcement {
  if (rule.effect === "deny") {
    return (classesRestrictedByDeny(rule) ?? []).length > 0 ? "full" : "not_applicable";
  }
  const target = rule.target;
  const channels: FlowChannel[] =
    target.kind === "data"
      ? [{ kind: "data" }]
      : [...toolsOf(ir).keys()]
          .filter((tool) => target.kind === "any_tool" || target.tool === tool)
          .map((tool) => ({ kind: "tool" as const, tool }));
  return channels.some((channel) => projectedReach(ir, channel).size > 0)
    ? "full"
    : "not_applicable";
}

function lower(input: unknown): LoweringResult<DataFlowPolicySpec> {
  try {
    const validated = validateIR(input);
    return validated.ok ? lowerValid(validated.ir) : { ok: false, code: "invalid_ir" };
  } catch {
    return { ok: false, code: "lowering_error" };
  }
}

/** IR → data-flow policy spec. */
export const dataFlowLowering: Lowering<DataFlowPolicySpec> = Object.freeze({
  layer: "dataflow",
  lower,
});
