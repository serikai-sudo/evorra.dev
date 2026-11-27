import { z } from "zod";

import { compareCodeUnits, contentId, deepFreeze, safePath, snapshotPlain } from "./canonical";
import { createFlowOracle, type FlowOracle } from "./flow-semantics";
import { accessesOf, databaseEnforcement, databaseLowering } from "./lower-database";
import { dataFlowEnforcement } from "./lower-dataflow";
import { networkEnforcement, networkLowering } from "./lower-network";
import { evaluateIR, type IRRequest, ruleApplies } from "./semantics";
import {
  contextOf,
  declaredOf,
  type DenyReason,
  parseShadowCall,
  policyOf,
  prepareCall,
  type ShadowCall,
  type ShadowCallContext,
  type ShadowPolicy,
  toolLabel,
} from "./shadow";
import type {
  DataClassId,
  DatabasePolicySpec,
  DbGrant,
  DbRevoke,
  DbRowPolicy,
  DbTable,
  FlowSink,
  LayerEnforcement,
  NetworkWithheld,
  NetworkZone,
  SecurityPolicyIR,
  ToolDecl,
} from "./types";
import { DATA_CLASSES, validateIR } from "./validate";

/**
 * Digital Twin: the outcome of ONE hypothetical tool call on every layer — policy (Cedar),
 * network (egress), data flow (sinks) and database (roles, grants, row-level security). Not a
 * replay (shadow) and not a universal property (prove): a glass box for one what-if.
 *
 * Grounding: every layer answers from an artifact that already exists — `evaluateIR` behind the
 * factory's own order (`prepareCall` from shadow), the flow oracle's `egressSet`, `flow` and
 * `invocable`, the network and database lowerings, and the very enforcement functions
 * `crossLayerCheck` uses. The twin aggregates; it reinvents no semantics. Where a source is
 * undecided, the layer says so.
 *
 * Literal discipline: a report carries only strings the IR declares (tool, branch, endpoint,
 * dataset, column and role ids), rule content addresses, enum values and fixed codes. Argument
 * values and names and the principal's own labels, roles and branch never appear.
 */

// --- Public types -------------------------------------------------------------------------------

/** The same shape as a shadow record: the trusted resolver's view of the call, never the agent's. */
export type Scenario = ShadowCall;

export type LayerStatus = "decided" | "undecided" | "not_applicable";

export type PolicyLayer = {
  readonly decision: "allow" | "deny";
  readonly reason: DenyReason;
  /** Content addresses of the rules that decided (permits on allow, denies on deny). */
  readonly rules: readonly string[];
};

export type NetworkLayer = {
  readonly status: LayerStatus;
  readonly egressPossible: boolean;
  /** Destinations the oracle admits for this very request; `resource` indexes `ir.resources`. */
  readonly endpoints: readonly {
    readonly resource: number;
    readonly endpoint: string;
    readonly zone: NetworkZone;
  }[];
  /** Declared destinations of the tool the network lowering refuses to open, and why. */
  readonly withheld: readonly {
    readonly endpoint: string;
    readonly reason: NetworkWithheld["reason"];
  }[];
};

/**
 * One admissible (class, sink) pair of the tool's reach. The oracle quantifies over every
 * principal, so this describes the tool, not the scenario's caller. For `other_tool`, `via` is
 * the receiving tool (index into `ir.resources`) and the class reaches its arguments from some
 * channel of the IR (the scenario's tool among them).
 */
export type ReachedSink = {
  readonly dataClass: DataClassId;
  readonly sink: FlowSink;
  readonly via?: number;
};

export type DataFlowLayer = {
  readonly status: LayerStatus;
  /** What the tool can ever deliver (oracle `flow`, quantified over every principal). */
  readonly toolReach: readonly ReachedSink[];
  /**
   * For this very call: the class is in the agent's hands (the call is allowed), it can leave
   * through the zones of the destinations admitted for this request, and it can be carried into
   * the arguments of every tool some caller can invoke (`receivers`, indices into `ir.resources`;
   * an over-approximation in the safe direction).
   */
  readonly scenarioClass: {
    readonly dataClass: DataClassId;
    readonly sinks: readonly FlowSink[];
    readonly receivers: readonly number[];
  };
};

export type RuleEnforcementRow = {
  readonly ruleId: string;
  /** Whether the rule applies to this request (false when there is no request). */
  readonly applies: boolean;
  readonly cedar: "full";
  readonly database: LayerEnforcement;
  readonly network: LayerEnforcement;
  readonly dataFlow: LayerEnforcement;
};

export type DatabaseLayer = {
  readonly status: LayerStatus;
  /** Roles the agent's session holds (PEP contract: every role whose labels ⊆ the agent's). */
  readonly roles: readonly string[];
  /** The datasets the tool touches, with their row-level-security state. */
  readonly tables: readonly DbTable[];
  readonly grants: readonly DbGrant[];
  readonly rowPolicies: readonly DbRowPolicy[];
  readonly revokes: readonly DbRevoke[];
  readonly enforcementByRule: readonly RuleEnforcementRow[];
  /**
   * Some rule touching the tool's datasets is enforced by the database only partially or not at
   * all: for this tool's data the database is coarser than the IR (a property of the IR and the
   * tool, not of the request).
   */
  readonly coarserThanIr: boolean;
};

export type TwinReport = {
  readonly version: "twin-v1";
  readonly irId: string;
  /** Sanitized echo: declared tool id or `[unknown]`, declared branch or `[undeclared]`. */
  readonly scenario: {
    readonly tool: string;
    readonly actor: "present" | "absent";
    readonly context: ShadowCallContext;
  };
  readonly policy: PolicyLayer;
  readonly network: NetworkLayer;
  readonly dataFlow: DataFlowLayer;
  readonly database: DatabaseLayer;
};

export type TwinErrorCode = "invalid_ir" | "invalid_scenario" | "invalid_options" | "twin_error";

export type TwinFailure = {
  readonly ok: false;
  readonly code: TwinErrorCode;
  readonly path: string;
};

export type SimulationResult = { readonly ok: true; readonly report: TwinReport } | TwinFailure;

// --- Options ------------------------------------------------------------------------------------

/** Reserved for future flags: only an empty object (or nothing) is accepted today. */
const optionsSchema = z.strictObject({});
const OPTION_FIELDS: ReadonlySet<string> = new Set();

function parseOptions(input: unknown): TwinFailure | undefined {
  if (input === undefined) {
    return undefined;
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
  if (parsed.success) {
    return undefined;
  }
  const issue = parsed.error.issues[0];
  const tail: PropertyKey[] = issue?.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
  return {
    ok: false,
    code: "invalid_options",
    path:
      issue === undefined
        ? "options"
        : safePath("options", [...issue.path, ...tail], OPTION_FIELDS),
  };
}

// --- Layers -------------------------------------------------------------------------------------

const DIRECT_SINKS = ["agent_response", "internal_network", "external_network"] as const;
const SINK_ORDER: readonly FlowSink[] = [
  "agent_response",
  "other_tool",
  "internal_network",
  "external_network",
  "audit_log",
];

function sortedBy<T>(items: readonly T[], key: (item: T) => string): T[] {
  return [...items].sort((left, right) => compareCodeUnits(key(left), key(right)));
}

function resourceIndex(ir: SecurityPolicyIR, toolId: string): number {
  return ir.resources.findIndex((resource) => resource.kind === "tool" && resource.id === toolId);
}

function toolsOf(ir: SecurityPolicyIR): ToolDecl[] {
  return ir.resources.filter((resource): resource is ToolDecl => resource.kind === "tool");
}

const NO_NETWORK = (status: LayerStatus): NetworkLayer => ({
  status,
  egressPossible: false,
  endpoints: [],
  withheld: [],
});

/** `egressSet` of the oracle for this very request, plus the lowering's reasons for closed destinations. */
function networkLayer(
  ir: SecurityPolicyIR,
  oracle: FlowOracle,
  tool: ToolDecl,
  request: IRRequest,
): NetworkLayer {
  const admitted = oracle.egressSet(request);
  const lowered = networkLowering.lower(ir);
  if (admitted === undefined || !lowered.ok) {
    return NO_NETWORK("undecided");
  }
  const resource = resourceIndex(ir, tool.id);
  const endpoints = sortedBy(
    tool.endpoints
      .filter((endpoint) => admitted.has(endpoint.id))
      .map((endpoint) => ({ resource, endpoint: endpoint.id, zone: endpoint.zone })),
    (entry) => entry.endpoint,
  );
  const withheld = sortedBy(
    lowered.output.withheld
      .filter((entry) => entry.tool === tool.id)
      .map((entry) => ({ endpoint: entry.endpoint, reason: entry.reason })),
    (entry) => entry.endpoint,
  );
  return { status: "decided", egressPossible: endpoints.length > 0, endpoints, withheld };
}

const NO_FLOW = (dataClass: DataClassId, status: LayerStatus): DataFlowLayer => ({
  status,
  toolReach: [],
  scenarioClass: { dataClass, sinks: [], receivers: [] },
});

function zoneSink(zone: NetworkZone): FlowSink {
  return zone === "external" ? "external_network" : "internal_network";
}

/**
 * `toolReach`: `oracle.flow` for every declared class and direct sink through the tool, and
 * `other_tool` per receiving tool. `scenarioClass`: what this allowed call can do with its own
 * class — the agent holds it, the admitted destinations' zones can carry it out, and every tool
 * some caller can invoke can receive it in its arguments.
 */
function dataFlowLayer(
  ir: SecurityPolicyIR,
  oracle: FlowOracle,
  tool: ToolDecl,
  request: IRRequest,
  network: NetworkLayer,
): DataFlowLayer {
  const scenarioClass = request.facts.targetDataClass;
  if (network.status !== "decided") {
    return NO_FLOW(scenarioClass, "undecided");
  }
  const declared = new Set(ir.dataClasses.map((entry) => entry.id));
  const labels = DATA_CLASSES.filter((dataClass) => declared.has(dataClass));
  const others = toolsOf(ir).filter((candidate) => candidate.id !== tool.id);
  const toolReach: ReachedSink[] = [];
  for (const label of labels) {
    for (const sink of DIRECT_SINKS) {
      const verdict = oracle.flow({ label, sink, via: { kind: "tool", tool: tool.id } });
      if (verdict.decision === "undecided") {
        return NO_FLOW(scenarioClass, "undecided");
      }
      if (verdict.decision === "allow") {
        toolReach.push({ dataClass: label, sink });
      }
    }
    for (const receiver of others) {
      const verdict = oracle.flow({
        label,
        sink: "other_tool",
        via: { kind: "tool", tool: receiver.id },
      });
      if (verdict.decision === "undecided") {
        return NO_FLOW(scenarioClass, "undecided");
      }
      if (verdict.decision === "allow") {
        toolReach.push({
          dataClass: label,
          sink: "other_tool",
          via: resourceIndex(ir, receiver.id),
        });
      }
    }
  }
  const receivers: number[] = [];
  for (const receiver of others) {
    const open = oracle.invocable(receiver.id);
    if (open === undefined) {
      return NO_FLOW(scenarioClass, "undecided");
    }
    if (open) {
      receivers.push(resourceIndex(ir, receiver.id));
    }
  }
  const reachable = new Set<FlowSink>(["agent_response"]);
  for (const endpoint of network.endpoints) {
    reachable.add(zoneSink(endpoint.zone));
  }
  if (receivers.length > 0) {
    reachable.add("other_tool");
  }
  return {
    status: "decided",
    toolReach,
    scenarioClass: {
      dataClass: scenarioClass,
      sinks: SINK_ORDER.filter((sink) => reachable.has(sink)),
      receivers: receivers.sort((left, right) => left - right),
    },
  };
}

function enforcementRows(
  ir: SecurityPolicyIR,
  request: IRRequest | undefined,
): RuleEnforcementRow[] {
  return ir.rules.map((rule) => ({
    ruleId: rule.id,
    applies: request !== undefined && ruleApplies(rule, request),
    cedar: "full" as const,
    database: databaseEnforcement(rule, ir),
    network: networkEnforcement(rule, ir),
    dataFlow: dataFlowEnforcement(rule, ir),
  }));
}

/**
 * The database lowering projected onto the agent's roles and the tool's datasets. Decided even
 * without a request: roles are a property of the principal, tables of the tool; `applies` is then
 * false everywhere.
 */
function databaseLayer(
  ir: SecurityPolicyIR,
  agentLabels: readonly string[],
  tool: ToolDecl | undefined,
  request: IRRequest | undefined,
): DatabaseLayer {
  const lowered = databaseLowering.lower(ir);
  const enforcementByRule = enforcementRows(ir, request);
  const datasets = new Set((tool?.effects ?? []).map((effect) => effect.dataset));
  const coarserThanIr = ir.rules.some(
    (rule) =>
      ["partial", "none"].includes(databaseEnforcement(rule, ir)) &&
      accessesOf(rule, ir).some((access) => datasets.has(access.dataset.id)),
  );
  if (!lowered.ok) {
    return {
      status: "undecided",
      roles: [],
      tables: [],
      grants: [],
      rowPolicies: [],
      revokes: [],
      enforcementByRule,
      coarserThanIr,
    };
  }
  const spec: DatabasePolicySpec = lowered.output;
  const roles = new Set(
    spec.roles
      .filter((role) => role.agentLabels.every((label) => agentLabels.includes(label)))
      .map((role) => role.id),
  );
  const holds = (grantee: string): boolean => grantee === "PUBLIC" || roles.has(grantee);
  const tables = sortedBy(
    spec.tables.filter((table) => datasets.has(table.name)),
    (table) => table.name,
  );
  const tableNames = new Set(tables.map((table) => table.name));
  const grants = sortedBy(
    spec.grants.filter((grant) => tableNames.has(grant.table) && holds(grant.grantee)),
    (grant) => `${grant.table}\u0000${grant.grantee}\u0000${grant.privilege}`,
  );
  const rowPolicies = sortedBy(
    spec.rowPolicies.filter((policy) => tableNames.has(policy.table) && holds(policy.appliesTo)),
    (policy) =>
      `${policy.table}\u0000${policy.command}\u0000${policy.mode}\u0000${policy.appliesTo}`,
  );
  const revokes = sortedBy(
    spec.revokes.filter((revoke) => tableNames.has(revoke.table) && holds(revoke.from)),
    (revoke) => `${revoke.table}\u0000${revoke.from}`,
  );
  return {
    status: "decided",
    roles: [...roles].sort(compareCodeUnits),
    tables,
    grants,
    rowPolicies,
    revokes,
    enforcementByRule,
    coarserThanIr,
  };
}

// --- Entry point --------------------------------------------------------------------------------

function simulate(
  irInput: unknown,
  scenarioInput: unknown,
  optionsInput: unknown,
): SimulationResult {
  const validated = validateIR(irInput);
  if (!validated.ok) {
    return { ok: false, code: "invalid_ir", path: validated.path };
  }
  const { ir } = validated;
  const record = parseShadowCall(scenarioInput);
  if (!record.ok) {
    // The shadow parser roots its paths at "record"; this is the scenario argument.
    return {
      ok: false,
      code: "invalid_scenario",
      path: `scenario${record.path.slice("record".length)}`,
    };
  }
  const options = parseOptions(optionsInput);
  if (options !== undefined) {
    return options;
  }
  const policy: ShadowPolicy = policyOf(ir);
  const declared = declaredOf(policy);
  const prepared = prepareCall(policy, record);
  const scenario = {
    tool: toolLabel(record.call.tool, declared),
    actor: record.call.principal.actor === undefined ? ("absent" as const) : ("present" as const),
    context: contextOf(record.call, declared),
  };
  const agentLabels = record.call.principal.agentLabels;
  const irId = contentId("ir", ir);
  if (prepared.kind !== "ready") {
    const report: TwinReport = {
      version: "twin-v1",
      irId,
      scenario,
      policy: { decision: "deny", reason: prepared.kind, rules: [] },
      network: NO_NETWORK("not_applicable"),
      dataFlow: NO_FLOW(record.call.context.dataClass, "not_applicable"),
      database: databaseLayer(
        ir,
        agentLabels,
        prepared.kind === "invalid_arguments" ? prepared.tool : undefined,
        undefined,
      ),
    };
    return { ok: true, report: deepFreeze(report) };
  }
  const { tool, request } = prepared;
  const decision = evaluateIR(ir, request);
  const oracle = createFlowOracle(ir);
  const network = networkLayer(ir, oracle, tool, request);
  const report: TwinReport = {
    version: "twin-v1",
    irId,
    scenario,
    policy: { decision: decision.decision, reason: "policy", rules: decision.rules },
    network,
    // A denied call delivers nothing to the agent: the flow question only arises on allow.
    dataFlow:
      decision.decision === "allow"
        ? dataFlowLayer(ir, oracle, tool, request, network)
        : NO_FLOW(request.facts.targetDataClass, "not_applicable"),
    database: databaseLayer(ir, agentLabels, tool, request),
  };
  return { ok: true, report: deepFreeze(report) };
}

/**
 * Simulates one hypothetical call on every layer. Never throws: invalid input is a failure with
 * a value-free path, an internal failure is `twin_error`, an undecided source marks its layer.
 */
export function simulateScenario(
  ir: unknown,
  scenario: unknown,
  options?: unknown,
): SimulationResult {
  try {
    return simulate(ir, scenario, options);
  } catch {
    return { ok: false, code: "twin_error", path: "twin" };
  }
}
