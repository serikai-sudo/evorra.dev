import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import {
  canonicalJson,
  cedarLowering,
  contentId,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  liftToIR,
  networkLowering,
  type CedarBundle,
  type ConsistencyReport,
  type DatabasePolicySpec,
  type DataFlowPolicySpec,
  type LoweringTrace,
  type NetworkPolicySpec,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { Disclosure } from "@mcpshield/ui/components/disclosure";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeAll, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import {
  destinationOf,
  ENFORCEMENT_CELL,
  fourLayerState,
  fourLayerView,
  LAYER_COLUMNS,
  layersAreForVersion,
  targetLabel,
  type FourLayerView,
} from "./four-layers";
import type { LiveMcpServer } from "./mcp-server";
import { bareIrHash } from "./policies";

/**
 * The Four layers view against the lowerings it is made of: the same IR the endpoint enforces,
 * lowered here a second time with the open compiler, so every number and every cell of the view
 * has an independent source in this file. The state machine is driven with a stub composition —
 * only `evidence.ir` and `irId` are read — and the `Disclosure` primitive is pinned as the server
 * would send it.
 */

let ir: SecurityPolicyIR;
let irId: string;
let cedar: CedarBundle;
let cedarTrace: LoweringTrace;
let database: DatabasePolicySpec;
let network: NetworkPolicySpec;
let dataFlow: DataFlowPolicySpec;
let report: ConsistencyReport;
let view: FourLayerView;

beforeAll(() => {
  const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  ir = lifted.ir;
  irId = contentId("ir", ir);
  const loweredCedar = cedarLowering.lower(ir);
  const loweredDatabase = databaseLowering.lower(ir);
  const loweredNetwork = networkLowering.lower(ir);
  const loweredDataFlow = dataFlowLowering.lower(ir);
  if (!loweredCedar.ok || !loweredDatabase.ok || !loweredNetwork.ok || !loweredDataFlow.ok) {
    throw new Error("lowering failed");
  }
  cedar = loweredCedar.output;
  cedarTrace = loweredCedar.trace;
  database = loweredDatabase.output;
  network = loweredNetwork.output;
  dataFlow = loweredDataFlow.output;
  report = crossLayerCheck(ir, { cedar, database, network, dataFlow });
  const result = fourLayerView(ir, irId);
  if (!result.ok) {
    throw new Error(`${result.layer} ${result.code}`);
  }
  view = result.view;
});

function stubLive(liveIr: unknown, liveIrId: string): LiveMcpServer {
  // Only the fields the view reads; the rest of a live server plays no part in the lowerings.
  return { evidence: { ir: liveIr }, irId: liveIrId } as unknown as LiveMcpServer;
}

function count(n: number, one: string, many: string): string {
  return `${String(n)} ${n === 1 ? one : many}`;
}

describe("the four-layer view of the live policy", () => {
  it("is the check's enforcement matrix, row for row, with the rule's effect and target", () => {
    expect(
      view.matrix.map(({ ruleId, cedar: c, database: d, network: n, dataFlow: f }) => ({
        ruleId,
        cedar: c,
        database: d,
        network: n,
        dataFlow: f,
      })),
    ).toEqual(report.enforcement);
    expect(view.ruleCount).toBe(ir.rules.length);
    expect(view.matrix).toHaveLength(ir.rules.length);
    for (const row of view.matrix) {
      const rule = ir.rules.find((candidate) => candidate.id === row.ruleId);
      expect(rule).toBeDefined();
      if (rule === undefined) {
        continue;
      }
      expect(row.effect).toBe(rule.effect);
      expect(row.target).toBe(targetLabel(rule.target));
    }
  });

  it("maps every cell to a pill word and tone from a closed table", () => {
    expect(ENFORCEMENT_CELL).toEqual({
      full: { label: "Full", tone: "ok" },
      partial: { label: "Partial", tone: "warn" },
      none: { label: "None", tone: "err" },
      not_applicable: { label: "n/a", tone: "neutral" },
    });
    expect(LAYER_COLUMNS).toEqual(["cedar", "database", "network", "dataFlow"]);
    for (const row of view.matrix) {
      for (const column of LAYER_COLUMNS) {
        expect(["ok", "warn", "err", "neutral"]).toContain(ENFORCEMENT_CELL[row[column]].tone);
      }
      expect(row.cedar).toBe("full");
    }
  });

  it("passes the check's flags and findings through and reads a verdict from them", () => {
    expect(view.consistent).toBe(report.consistent);
    expect(view.fullyEnforced).toBe(report.fullyEnforced);
    expect(view.findings).toEqual(report.findings);
    const expected = report.fullyEnforced
      ? { tone: "ok", text: "Consistent · fully enforced" }
      : report.consistent
        ? { tone: "warn", text: "Consistent · partially enforced" }
        : {
            tone: "err",
            text: `Inconsistent · ${count(report.findings.length, "finding", "findings")}`,
          };
    expect(view.verdict).toEqual(expected);
    // The sample policy, lowered without datasets or endpoints, is consistent and fully enforced:
    // what the database and network cannot see reads n/a, never partial.
    expect(view.verdict.tone).toBe("ok");
    expect(view.findings).toEqual([]);
  });

  it("lists the Cedar policies by id with the rules the trace attributes to them", () => {
    const ids = Object.keys(cedar.policies).sort();
    expect(view.cedar.policies.map((policy) => policy.id)).toEqual(ids);
    for (const policy of view.cedar.policies) {
      expect(policy.effect).toBe(policy.id.startsWith("forbid-") ? "forbid" : "permit");
      expect(policy.ruleIds).toEqual(
        cedarTrace
          .filter((entry) => entry.artifacts.includes(policy.id))
          .map((entry) => entry.ruleId)
          .sort(),
      );
      expect(policy.ruleIds.length).toBeGreaterThan(0);
    }
    for (const row of view.matrix) {
      const entry = cedarTrace.find((candidate) => candidate.ruleId === row.ruleId);
      expect(row.cedarPolicyIds).toEqual(entry?.artifacts ?? []);
      for (const id of row.cedarPolicyIds) {
        expect(ids).toContain(id);
      }
    }
    expect(view.cedar.schemaBytes).toBe(Buffer.byteLength(cedar.schema, "utf8"));
    expect(view.cedar.summary).toBe(`${count(ids.length, "policy", "policies")} · deny-by-default`);
  });

  it("carries the database, network and data-flow specs by their own counts", () => {
    expect(view.database.sessionFacts).toEqual(database.sessionFacts);
    expect(view.database.roles).toEqual(
      database.roles.map((role) => ({ id: role.id, labels: role.agentLabels })),
    );
    expect(view.database.tables).toHaveLength(database.tables.length);
    expect(view.database.grants).toHaveLength(database.grants.length);
    expect(view.database.rowPolicies).toHaveLength(database.rowPolicies.length);
    expect(view.database.revokes).toHaveLength(database.revokes.length);
    // The live vocabulary declares no datasets and no endpoints; the panels must say so from the
    // spec, not from a constant.
    expect(database.tables).toEqual([]);
    expect(view.database.summary).toBe("db-v1 · no tables declared");
    expect(view.database.roles.length).toBeGreaterThan(0);

    expect(view.network.permits).toHaveLength(network.permits.length);
    expect(view.network.restrictions).toEqual(
      network.restrictions.map((restriction) => ({
        tool: restriction.tool,
        rule: restriction.rule,
      })),
    );
    expect(view.network.withheld).toEqual(network.withheld);
    expect(network.permits).toEqual([]);
    expect(view.network.summary).toBe(
      `net-v1 · default deny · 0 permits${network.withheld.length === 0 ? "" : ` · ${String(network.withheld.length)} withheld`}`,
    );

    expect(view.dataFlow.labels).toEqual(dataFlow.labels);
    expect(view.dataFlow.sinks).toEqual(dataFlow.sinks);
    expect(view.dataFlow.flows).toHaveLength(dataFlow.flows.length);
    expect(view.dataFlow.flows.map((flow) => [flow.label, flow.sink, flow.sources])).toEqual(
      dataFlow.flows.map((flow) => [flow.label, flow.sink, flow.sources]),
    );
    for (const [index, flow] of view.dataFlow.flows.entries()) {
      const source = dataFlow.flows[index];
      expect(flow.via).toBe(
        source?.via.kind === "tool" ? `via ${source.via.tool}` : "via direct data access",
      );
    }
    expect(view.dataFlow.summary).toBe(
      `flow-v1 · ${count(dataFlow.labels.length, "label", "labels")} · ${count(dataFlow.flows.length, "flow", "flows")}`,
    );
  });

  it("spells a destination and a target the way the guard and the IR do", () => {
    expect(destinationOf({ host: "core-banking.internal", port: 443, protocol: "https" })).toBe(
      "core-banking.internal:443/https",
    );
    expect(destinationOf({ host: "::1", port: 6379, protocol: "redis" })).toBe("::1:6379/redis");
    expect(targetLabel({ kind: "tool", tool: "credit-dossier-read" })).toBe(
      "tool · credit-dossier-read",
    );
    expect(targetLabel({ kind: "any_tool" })).toBe("any tool");
    expect(targetLabel({ kind: "data", dataClass: "pii" })).toBe("data · pii");
    expect(targetLabel({ kind: "data" })).toBe("data · any class");
  });

  it("builds the labels-by-sink matrix in the spec's order from the admissible flows", () => {
    expect(view.dataFlow.matrix.map((row) => row.label)).toEqual(dataFlow.labels);
    const sinks = dataFlow.sinks.map((sink) => sink.sink);
    let allowed = 0;
    let denied = 0;
    for (const row of view.dataFlow.matrix) {
      expect(row.cells.map((cell) => cell.sink)).toEqual(sinks);
      for (const cell of row.cells) {
        const admissible = dataFlow.flows.some(
          (flow) => flow.label === row.label && flow.sink === cell.sink,
        );
        expect(cell.allowed).toBe(admissible);
        if (admissible) {
          allowed += 1;
        } else {
          denied += 1;
        }
      }
    }
    expect(allowed).toBeGreaterThan(0);
    expect(denied).toBeGreaterThan(0);
  });

  it("is frozen and deterministic", () => {
    expect(Object.isFrozen(view)).toBe(true);
    expect(Object.isFrozen(view.matrix)).toBe(true);
    expect(Object.isFrozen(view.matrix[0])).toBe(true);
    expect(Object.isFrozen(view.cedar.policies)).toBe(true);
    expect(Object.isFrozen(view.dataFlow.matrix)).toBe(true);
    expect(Object.isFrozen(view.verdict)).toBe(true);
    const again = fourLayerView(ir, irId);
    const andAgain = fourLayerView(JSON.parse(JSON.stringify(ir)), irId);
    expect(again.ok && andAgain.ok).toBe(true);
    if (again.ok && andAgain.ok) {
      expect(canonicalJson(again.view)).toBe(canonicalJson(view));
      expect(canonicalJson(andAgain.view)).toBe(canonicalJson(view));
    }
  });

  it("carries no policy text, no schema and no requirement", () => {
    const text = JSON.stringify(view);
    expect(text).not.toContain(SAMPLE_REQUIREMENT);
    expect(text).not.toContain("permit(");
    expect(text).not.toContain("forbid(");
    expect(text).not.toContain(cedar.schema);
    for (const policyText of Object.values(cedar.policies)) {
      expect(text).not.toContain(policyText);
    }
    // Every string in the view is an identifier of the IR, a generated id, a code or copy.
    const declared = new Set<string>([
      ...ir.rules.map((rule) => rule.id),
      ...ir.resources.map((resource) => resource.id),
      ...ir.subjects.map((subject) => subject.id),
      ...ir.dataClasses.map((dataClass) => dataClass.id),
      ...Object.keys(cedar.policies),
      ...database.roles.map((role) => role.id),
      ...database.sessionFacts.flatMap((fact) => [fact.fact, fact.setting, fact.type]),
      ...dataFlow.sinks.flatMap((sink) => [sink.sink, sink.contents]),
      irId,
    ]);
    const strings = collectStrings(view).filter((value) => !declared.has(value));
    for (const value of strings) {
      // What is left is the view's own copy: summaries, verdicts, targets and `via` sentences.
      expect(value).toMatch(
        /^(?:Consistent|Inconsistent|tool · |any tool|data · |via |\d+ (?:polic|table|permit|label|flow|finding)|db-v1|net-v1|flow-v1|allow|deny|permit|forbid|full|partial|none|not_applicable|ok|warn|err|neutral|forced|enabled|disabled|permissive|restrictive|REVOKE|SELECT|INSERT|UPDATE|DELETE)/u,
      );
    }
  });

  it("refuses garbage with one fixed code at the first layer", () => {
    for (const garbage of [{}, null, [], "ir", { version: "ir-v1" }]) {
      expect(fourLayerView(garbage, "ir-x")).toEqual({
        ok: false,
        layer: "cedar",
        code: "invalid_ir",
      });
    }
  });
});

function collectStrings(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }
  if (Array.isArray(value)) {
    return value.flatMap(collectStrings);
  }
  if (typeof value === "object" && value !== null) {
    return Object.values(value).flatMap(collectStrings);
  }
  return [];
}

describe("the tab's state from the composition's outcome", () => {
  it("is building while nothing has settled and failed with the step that refused", () => {
    expect(fourLayerState({ kind: "building" })).toEqual({ kind: "building" });
    expect(fourLayerState({ kind: "failed", code: "worker_unavailable" })).toEqual({
      kind: "failed",
      code: "worker_unavailable",
    });
  });

  it("lowers the running composition's IR once and keeps the view for that composition", () => {
    const live = stubLive(ir, irId);
    const first = fourLayerState({ kind: "running", live });
    const second = fourLayerState({ kind: "running", live });
    expect(first.kind).toBe("live");
    expect(second.kind).toBe("live");
    if (first.kind !== "live" || second.kind !== "live") {
      return;
    }
    expect(first.view.irId).toBe(irId);
    expect(first.view.matrix).toEqual(view.matrix);
    // Memoised per composition object: the same reference, not a second lowering.
    expect(second.view).toBe(first.view);
    // Another composition is another key, even over the same IR.
    const other = fourLayerState({ kind: "running", live: stubLive(ir, "ir-" + "0".repeat(32)) });
    expect(other.kind).toBe("live");
    if (other.kind === "live") {
      expect(other.view).not.toBe(first.view);
      expect(other.view.irId).toBe("ir-" + "0".repeat(32));
    }
  });

  it("reports a lowering that refuses the composition's IR instead of hiding it", () => {
    expect(fourLayerState({ kind: "running", live: stubLive({ nope: true }, "ir-x") })).toEqual({
      kind: "lowering_failed",
      layer: "cedar",
      code: "invalid_ir",
    });
  });

  it("knows whether the layers are the version's by the bare IR hash", () => {
    const bare = bareIrHash(irId);
    expect(bare).toBeDefined();
    expect(layersAreForVersion(view, bare ?? "")).toBe(true);
    expect(layersAreForVersion(view, "0".repeat(32))).toBe(false);
    expect(layersAreForVersion(view, "")).toBe(false);
  });
});

describe("Disclosure", () => {
  function render(props: Partial<Parameters<typeof Disclosure>[0]>): string {
    return renderToStaticMarkup(
      createElement(Disclosure, {
        title: "Database",
        children: createElement("p", null, "body"),
        ...props,
      }),
    );
  }

  it("starts closed: a button that says so, controlling a hidden region that names it back", () => {
    const markup = render({ meta: "db-v1 · no tables declared" });
    expect(markup).toContain('type="button"');
    expect(markup).toContain('aria-expanded="false"');
    expect(markup).toContain('role="region"');
    expect(markup).toMatch(/<div id="[^"]+" role="region" aria-labelledby="[^"]+" hidden=""/u);
    expect(markup).toMatch(/<h3[\s>]/u);
    expect(markup).not.toMatch(/<h2[\s>]/u);
    expect(markup).toContain("Database");
    expect(markup).toContain("db-v1 · no tables declared");
    expect(markup).toContain("<p>body</p>");
    expect(markup).toContain("focus-visible:ring-accent-ring");
    expect(markup).toContain("cursor-pointer");
    expect(markup).not.toContain("rotate-90");

    const buttonId = /<button [^>]*\bid="([^"]+)"/u.exec(markup)?.[1];
    const controls = /aria-controls="([^"]+)"/u.exec(markup)?.[1];
    const regionId = /<div id="([^"]+)" role="region"/u.exec(markup)?.[1];
    const labelledBy = /aria-labelledby="([^"]+)"/u.exec(markup)?.[1];
    expect(buttonId).toBeDefined();
    expect(regionId).toBeDefined();
    expect(controls).toBe(regionId);
    expect(labelledBy).toBe(buttonId);
    expect(buttonId).not.toBe(regionId);
  });

  it("opens by default when asked, turning the chevron and dropping hidden", () => {
    const markup = render({ defaultOpen: true });
    expect(markup).toContain('aria-expanded="true"');
    expect(markup).not.toContain(" hidden=");
    expect(markup).toContain("rotate-90");
  });

  it("sits in an h2 when it is a section of its own", () => {
    const markup = render({ headingLevel: 2 });
    expect(markup).toMatch(/<h2[\s>]/u);
    expect(markup).not.toMatch(/<h3[\s>]/u);
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
