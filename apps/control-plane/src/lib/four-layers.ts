import {
  cedarLowering,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  networkLowering,
  validateIR,
  type CedarBundle,
  type ConsistencyFinding,
  type ConsistencyReport,
  type DatabasePolicySpec,
  type DataFlowPolicySpec,
  type DbGrant,
  type DbRevoke,
  type DbRowPolicy,
  type FlowChannel,
  type FlowSink,
  type IRRule,
  type LayerEnforcement,
  type LayerName,
  type LoweringErrorCode,
  type LoweringTrace,
  type NetworkPermit,
  type NetworkPolicySpec,
  type RuleEnforcement,
  type SecurityPolicyIR,
  type TargetSelector,
} from "@mcpshield/security-ir";
import type { StatusTone } from "@mcpshield/ui/components/status-pill";

import {
  getLiveMcpServer,
  getLiveServerOutcome,
  type LiveMcpServer,
  type LiveServerOutcome,
  type LiveServerUnavailable,
} from "./mcp-server";
import { bareIrHash } from "./policies";

/**
 * The Four layers tab as a view model: one IR lowered to Cedar, the database, the network and the
 * data-flow layer, and the cross-layer check over the four, computed once and flattened to what
 * the tab draws.
 *
 * The IR is the one the endpoint is enforcing — `live.evidence.ir`, the same surface the passport
 * is built from — never a second lift of the rule. The lowerings are the open compiler's own
 * (`@mcpshield/security-ir`), so the matrix on the screen is the matrix a regulator recomputes from
 * the passport, not a sketch of it.
 *
 * Discipline on literals: the view carries identifiers the IR declares (rule ids, tool ids, data
 * classes, role ids, dataset and column names, endpoint ids), closed-set codes and counts. It never
 * carries Cedar text, the requirement, or the contents of a row-policy predicate — only whether a
 * `USING` or `WITH CHECK` clause exists. Findings are printed as their code, layer, path and detail,
 * which the check already keeps literal-free.
 */

export const LAYER_COLUMNS = ["cedar", "database", "network", "dataFlow"] as const;

export type LayerColumn = (typeof LAYER_COLUMNS)[number];

export const LAYER_LABEL: Readonly<Record<LayerColumn, string>> = Object.freeze({
  cedar: "Cedar",
  database: "Database",
  network: "Network",
  dataFlow: "Data flow",
});

/** How one cell of the enforcement matrix reads: the word and the pill tone. */
export const ENFORCEMENT_CELL: Readonly<
  Record<LayerEnforcement, { readonly label: string; readonly tone: StatusTone }>
> = Object.freeze({
  full: Object.freeze({ label: "Full", tone: "ok" }),
  partial: Object.freeze({ label: "Partial", tone: "warn" }),
  none: Object.freeze({ label: "None", tone: "err" }),
  not_applicable: Object.freeze({ label: "n/a", tone: "neutral" }),
});

export type MatrixRow = RuleEnforcement & {
  readonly effect: IRRule["effect"];
  /** The rule's target, as words: `tool · <id>`, `any tool`, `data · <class>`, `data · any class`. */
  readonly target: string;
  /** The Cedar policy ids this rule produced (many rules can share one policy). */
  readonly cedarPolicyIds: readonly string[];
};

export type CedarPolicyView = {
  readonly id: string;
  readonly effect: "permit" | "forbid";
  /** The IR rules that produced this policy. */
  readonly ruleIds: readonly string[];
};

export type SourcedLine = { readonly text: string; readonly sources: readonly string[] };

export type FourLayerView = {
  readonly irId: string;
  readonly ruleCount: number;
  readonly consistent: boolean;
  readonly fullyEnforced: boolean;
  readonly verdict: { readonly tone: StatusTone; readonly text: string };
  /** One row per IR rule, in the order of the check's `enforcement`. */
  readonly matrix: readonly MatrixRow[];
  readonly cedar: {
    readonly summary: string;
    readonly schemaBytes: number;
    readonly policies: readonly CedarPolicyView[];
  };
  readonly database: {
    readonly summary: string;
    readonly sessionFacts: DatabasePolicySpec["sessionFacts"];
    readonly roles: readonly { readonly id: string; readonly labels: readonly string[] }[];
    readonly tables: readonly {
      readonly name: string;
      readonly rls: "forced" | "enabled" | "disabled";
    }[];
    readonly grants: readonly SourcedLine[];
    readonly rowPolicies: readonly SourcedLine[];
    readonly revokes: readonly SourcedLine[];
  };
  readonly network: {
    readonly summary: string;
    readonly permits: readonly {
      readonly tool: string;
      readonly destination: string;
      readonly zone: NetworkPermit["zone"];
      readonly rule: string;
    }[];
    readonly restrictions: readonly { readonly tool: string; readonly rule: string }[];
    readonly withheld: NetworkPolicySpec["withheld"];
  };
  readonly dataFlow: {
    readonly summary: string;
    readonly labels: DataFlowPolicySpec["labels"];
    readonly sinks: DataFlowPolicySpec["sinks"];
    readonly flows: readonly {
      readonly label: string;
      readonly sink: FlowSink;
      readonly via: string;
      readonly sources: readonly string[];
    }[];
    /** Labels × sinks, sinks in the spec's order: is the pair an admissible flow? */
    readonly matrix: readonly {
      readonly label: string;
      readonly cells: readonly { readonly sink: FlowSink; readonly allowed: boolean }[];
    }[];
  };
  readonly findings: readonly ConsistencyFinding[];
};

export type FourLayerResult =
  | { readonly ok: true; readonly view: FourLayerView }
  /** A lowering refused the IR; `layer` is the first one that did. */
  | { readonly ok: false; readonly layer: LayerName; readonly code: LoweringErrorCode };

/**
 * What the tab shows, from the composition's outcome:
 *   - `building`: nothing has settled in this process; the page asks for the endpoint and refreshes;
 *   - `failed`: the composition refused at a fixed step, for the life of the process;
 *   - `lowering_failed`: the endpoint is up but a lowering refused its IR — which cannot happen
 *     for a composition that validated its own bundle, so it is reported, never papered over;
 *   - `live`: the four layers of the policy the endpoint is enforcing.
 */
export type FourLayerState =
  | { readonly kind: "building" }
  | { readonly kind: "failed"; readonly code: LiveServerUnavailable }
  | {
      readonly kind: "lowering_failed";
      readonly layer: LayerName;
      readonly code: LoweringErrorCode;
    }
  | { readonly kind: "live"; readonly view: FourLayerView };

const BUILDING: FourLayerState = Object.freeze({ kind: "building" });

/**
 * The four layers and the check, from an IR. Pure: the same IR gives the same view, byte for byte.
 * The IR is validated first so that garbage is one fixed refusal and the rest of the function reads
 * a typed document; every lowering validates again on its own, as it must for untrusted input.
 */
export function fourLayerView(ir: unknown, irId: string): FourLayerResult {
  const valid = validateIR(ir);
  if (!valid.ok) {
    return Object.freeze({ ok: false, layer: "cedar", code: valid.code });
  }
  const cedar = cedarLowering.lower(valid.ir);
  if (!cedar.ok) {
    return Object.freeze({ ok: false, layer: "cedar", code: cedar.code });
  }
  const database = databaseLowering.lower(valid.ir);
  if (!database.ok) {
    return Object.freeze({ ok: false, layer: "database", code: database.code });
  }
  const network = networkLowering.lower(valid.ir);
  if (!network.ok) {
    return Object.freeze({ ok: false, layer: "network", code: network.code });
  }
  const dataFlow = dataFlowLowering.lower(valid.ir);
  if (!dataFlow.ok) {
    return Object.freeze({ ok: false, layer: "dataflow", code: dataFlow.code });
  }
  const report = crossLayerCheck(valid.ir, {
    cedar: cedar.output,
    database: database.output,
    network: network.output,
    dataFlow: dataFlow.output,
  });
  return Object.freeze({
    ok: true,
    view: deepFreeze(
      buildView(
        valid.ir,
        irId,
        cedar.output,
        cedar.trace,
        database.output,
        network.output,
        dataFlow.output,
        report,
      ),
    ),
  });
}

function buildView(
  ir: SecurityPolicyIR,
  irId: string,
  cedar: CedarBundle,
  cedarTrace: LoweringTrace,
  database: DatabasePolicySpec,
  network: NetworkPolicySpec,
  dataFlow: DataFlowPolicySpec,
  report: ConsistencyReport,
): FourLayerView {
  const rulesById = new Map(ir.rules.map((rule) => [rule.id, rule]));
  const policiesByRule = new Map(cedarTrace.map((entry) => [entry.ruleId, entry.artifacts]));

  const matrix: MatrixRow[] = report.enforcement.map((row) => {
    const rule = rulesById.get(row.ruleId);
    return {
      ...row,
      effect: rule?.effect ?? "deny",
      target: rule === undefined ? "unknown rule" : targetLabel(rule.target),
      cedarPolicyIds: policiesByRule.get(row.ruleId) ?? [],
    };
  });

  const policyIds = Object.keys(cedar.policies).sort(byCodeUnits);
  const policies: CedarPolicyView[] = policyIds.map((id) => ({
    id,
    effect: id.startsWith("forbid-") ? "forbid" : "permit",
    ruleIds: cedarTrace
      .filter((entry) => entry.artifacts.includes(id))
      .map((entry) => entry.ruleId)
      .sort(byCodeUnits),
  }));

  const forcedTables = database.tables.filter((table) => table.rowLevelSecurity.forced).length;

  return {
    irId,
    ruleCount: ir.rules.length,
    consistent: report.consistent,
    fullyEnforced: report.fullyEnforced,
    verdict: verdictOf(report),
    matrix,
    cedar: {
      summary: `${count(policyIds.length, "policy", "policies")} · deny-by-default`,
      schemaBytes: Buffer.byteLength(cedar.schema, "utf8"),
      policies,
    },
    database: {
      summary:
        database.tables.length === 0
          ? "db-v1 · no tables declared"
          : `db-v1 · RLS forced on ${String(forcedTables)} of ${count(database.tables.length, "table", "tables")}`,
      sessionFacts: database.sessionFacts,
      roles: database.roles.map((role) => ({ id: role.id, labels: role.agentLabels })),
      tables: database.tables.map((table) => ({
        name: table.name,
        rls: table.rowLevelSecurity.forced
          ? "forced"
          : table.rowLevelSecurity.enabled
            ? "enabled"
            : "disabled",
      })),
      grants: database.grants.map((grant) => ({ text: grantText(grant), sources: grant.sources })),
      rowPolicies: database.rowPolicies.map((policy) => ({
        text: rowPolicyText(policy),
        sources: policy.sources,
      })),
      revokes: database.revokes.map((revoke) => ({
        text: revokeText(revoke),
        sources: revoke.sources,
      })),
    },
    network: {
      summary:
        `net-v1 · default deny · ${count(network.permits.length, "permit", "permits")}` +
        (network.withheld.length === 0 ? "" : ` · ${String(network.withheld.length)} withheld`),
      permits: network.permits.map((permit) => ({
        tool: permit.tool,
        destination: destinationOf(permit),
        zone: permit.zone,
        rule: permit.rule,
      })),
      restrictions: network.restrictions.map((restriction) => ({
        tool: restriction.tool,
        rule: restriction.rule,
      })),
      withheld: network.withheld,
    },
    dataFlow: {
      summary: `flow-v1 · ${count(dataFlow.labels.length, "label", "labels")} · ${count(dataFlow.flows.length, "flow", "flows")}`,
      labels: dataFlow.labels,
      sinks: dataFlow.sinks,
      flows: dataFlow.flows.map((flow) => ({
        label: flow.label,
        sink: flow.sink,
        via: viaText(flow.via),
        sources: flow.sources,
      })),
      matrix: dataFlow.labels.map((label) => ({
        label,
        cells: dataFlow.sinks.map(({ sink }) => ({
          sink,
          allowed: dataFlow.flows.some((flow) => flow.label === label && flow.sink === sink),
        })),
      })),
    },
    findings: report.findings,
  };
}

function verdictOf(report: ConsistencyReport): FourLayerView["verdict"] {
  if (report.fullyEnforced) {
    return { tone: "ok", text: "Consistent · fully enforced" };
  }
  if (report.consistent) {
    return { tone: "warn", text: "Consistent · partially enforced" };
  }
  return {
    tone: "err",
    text: `Inconsistent · ${count(report.findings.length, "finding", "findings")}`,
  };
}

export function targetLabel(target: TargetSelector): string {
  switch (target.kind) {
    case "tool":
      return `tool · ${target.tool}`;
    case "any_tool":
      return "any tool";
    case "data":
      return target.dataClass === undefined ? "data · any class" : `data · ${target.dataClass}`;
  }
}

/** `host:port/protocol`, the way the egress guard is asked about a destination. */
export function destinationOf(permit: {
  readonly host: string;
  readonly port: number;
  readonly protocol: string;
}): string {
  return `${permit.host}:${String(permit.port)}/${permit.protocol}`;
}

function grantText(grant: DbGrant): string {
  const columns = grant.columns === undefined ? "" : `(${grant.columns.join(", ")})`;
  const option = grant.withGrantOption ? " WITH GRANT OPTION" : "";
  return `${grant.privilege} ON ${grant.table}${columns} TO ${grant.grantee}${option}`;
}

/** The clauses a row policy has, never their predicates: a predicate quotes the IR's values. */
function rowPolicyText(policy: DbRowPolicy): string {
  const clauses = [
    policy.using === undefined ? [] : ["USING"],
    policy.withCheck === undefined ? [] : ["WITH CHECK"],
  ].flat();
  const suffix = clauses.length === 0 ? "" : ` · ${clauses.join(" · ")}`;
  return `${policy.mode} ${policy.command} ON ${policy.table} TO ${policy.appliesTo}${suffix}`;
}

function revokeText(revoke: DbRevoke): string {
  const privileges = revoke.privileges === "ALL" ? "ALL" : revoke.privileges.join(", ");
  const columns = revoke.columns === undefined ? "" : `(${revoke.columns.join(", ")})`;
  return `REVOKE ${privileges} ON ${revoke.table}${columns} FROM ${revoke.from}`;
}

function viaText(via: FlowChannel): string {
  return via.kind === "tool" ? `via ${via.tool}` : "via direct data access";
}

function count(n: number, one: string, many: string): string {
  return `${String(n)} ${n === 1 ? one : many}`;
}

function byCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * The view for the composition that is running, computed once per composition. Keyed by the live
 * object itself, so a view can never be served for a composition other than the one that produced
 * it, and so the key disappears with the composition. The cross-layer check judges the network and
 * data-flow layers over oracle lattices, which is real work on a page that re-renders on every
 * request.
 */
const views = new WeakMap<LiveMcpServer, FourLayerResult>();

export function fourLayerState(outcome: LiveServerOutcome): FourLayerState {
  if (outcome.kind === "building") {
    return BUILDING;
  }
  if (outcome.kind === "failed") {
    return Object.freeze({ kind: "failed", code: outcome.code });
  }
  const live = outcome.live;
  let result = views.get(live);
  if (result === undefined) {
    result = fourLayerView(live.evidence.ir, live.irId);
    views.set(live, result);
  }
  return result.ok
    ? Object.freeze({ kind: "live", view: result.view })
    : Object.freeze({ kind: "lowering_failed", layer: result.layer, code: result.code });
}

/**
 * What the page reads. It never awaits the composition: the hub renders without a loading boundary
 * by design, so an await here would hold the whole page for the seconds the first build takes.
 * While nothing has settled it asks for the endpoint and lets the page refresh (`RunRefresh`), the
 * way the server screen does.
 */
export function readFourLayers(): FourLayerState {
  const outcome = getLiveServerOutcome();
  if (outcome.kind === "building") {
    void getLiveMcpServer().catch(() => undefined);
  }
  return fourLayerState(outcome);
}

/** Whether the layers shown are those of the register version in view. */
export function layersAreForVersion(view: FourLayerView, irHash: string): boolean {
  return bareIrHash(view.irId) === irHash;
}

function deepFreeze<T>(value: T): T {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) {
    return value;
  }
  for (const child of Object.values(value)) {
    deepFreeze(child);
  }
  return Object.freeze(value);
}
