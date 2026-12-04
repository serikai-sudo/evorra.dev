import { Alert } from "@mcpshield/ui/components/alert";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import { Card } from "@mcpshield/ui/components/card";
import { Disclosure } from "@mcpshield/ui/components/disclosure";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { Section } from "@mcpshield/ui/components/section";
import { StatusPill, type StatusTone } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import type { Metadata } from "next";
import type { JSX, ReactNode } from "react";

import { RunRefresh } from "@/components/run-refresh";
import {
  ENFORCEMENT_CELL,
  LAYER_COLUMNS,
  LAYER_LABEL,
  layersAreForVersion,
  readFourLayers,
  type FourLayerState,
  type FourLayerView,
} from "@/lib/four-layers";
import { endpointStatus } from "@/lib/live-server";
import type { PolicyDetail } from "@/lib/policies";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Four layers" };

/**
 * The Four layers tab: the policy the endpoint is enforcing, lowered to Cedar, the database, the
 * network and the data-flow layer, with the cross-layer check over the four.
 *
 * The page reads the composition's outcome and never awaits it: the hub has no loading boundary by
 * design (a 404 must be a 404), so a page that awaited the first build would hold the whole HTML
 * for seconds. While nothing has settled it asks for the endpoint and refreshes itself.
 *
 * The layers are of the policy the endpoint enforces, whichever version of the register this tab
 * sits under. When the two differ the page says so above the layers and invents nothing for the
 * version in view: there is no per-version lowering here, and a matrix nothing produced would be a
 * claim.
 */
export default async function LayersPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  const found = await loadVersionTab(params);
  if (found === undefined) {
    return null;
  }
  const state = readFourLayers();
  return (
    <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <Body state={state} policy={found.policy} />
    </div>
  );
}

function Body({
  state,
  policy,
}: {
  readonly state: FourLayerState;
  readonly policy: PolicyDetail;
}): JSX.Element {
  switch (state.kind) {
    case "building":
      return (
        <Card>
          <div role="status" aria-busy="true" data-testid="four-layers-state" data-kind="building">
            <h2 className="font-display text-h3 font-bold text-ink-strong">
              Composing the endpoint…
            </h2>
            <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
              The four layers are derived from the policy the endpoint enforces, and nothing has
              been served from this process yet. This page refreshes on its own and shows the layers
              when the composition settles.
            </p>
          </div>
          <RunRefresh running />
        </Card>
      );
    case "failed":
      return (
        <div data-testid="four-layers-state" data-kind="failed">
          <Alert tone="err" title="The endpoint did not come up">
            {endpointStatus({ kind: "failed", code: state.code }).detail}
          </Alert>
        </div>
      );
    case "lowering_failed":
      return (
        <div data-testid="four-layers-state" data-kind="lowering_failed">
          <Alert tone="err" title="A layer could not be derived">
            The endpoint is serving, but one lowering refused its IR:{" "}
            <span className="font-mono">
              {state.layer} · {state.code}
            </span>
            . The composition validated the same IR when it started, so this points at the lowering,
            not at the policy.
          </Alert>
        </div>
      );
    case "live":
      return <LiveLayers view={state.view} policy={policy} />;
  }
}

function LiveLayers({
  view,
  policy,
}: {
  readonly view: FourLayerView;
  readonly policy: PolicyDetail;
}): JSX.Element {
  const notDeployed = !layersAreForVersion(view, policy.irHash);
  return (
    <div className="flex flex-col gap-6" data-testid="four-layers-state" data-kind="live">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[70ch] text-body text-ink-muted">
          One Security IR, lowered by the open compiler to four layers and checked against each of
          them.
        </p>
        <SourceBadge
          source="live"
          note="Derived in this process from the policy the endpoint is enforcing."
        />
      </div>

      {notDeployed ? (
        <Alert tone="warn" data-testid="not-deployed-note">
          These layers are for the policy the endpoint is enforcing (
          <span className="font-mono">{view.irId}</span>), not for version {policy.versionNumber}.
          Layers are derived from the deployed policy; this version is not deployed.
        </Alert>
      ) : null}

      <Overview view={view} />

      <Section
        title="Enforcement matrix"
        note="How completely each layer enforces each rule on its own. Cedar always reads full: the IR is written for it."
      >
        <EnforcementMatrix view={view} />
      </Section>

      <Section
        title="The four layers"
        note="Each panel is the lowering's output as the check saw it. Identifiers are shown; policy text and predicates are not."
      >
        <div className="grid gap-4">
          <Card padded={false}>
            <Disclosure title="Cedar" meta={view.cedar.summary} defaultOpen>
              <CedarPanel view={view} />
            </Disclosure>
          </Card>
          <Card padded={false}>
            <Disclosure title="Database" meta={view.database.summary}>
              <DatabasePanel view={view} />
            </Disclosure>
          </Card>
          <Card padded={false}>
            <Disclosure title="Network" meta={view.network.summary}>
              <NetworkPanel view={view} />
            </Disclosure>
          </Card>
          <Card padded={false}>
            <Disclosure title="Data flow" meta={view.dataFlow.summary}>
              <DataFlowPanel view={view} />
            </Disclosure>
          </Card>
        </div>
      </Section>

      <Section
        title="Cross-layer check"
        note="Each layer compared with the IR's projection onto it. A finding is a deviation; the matrix above says how much of a rule a layer can see."
      >
        <CrossLayerCard view={view} />
      </Section>
    </div>
  );
}

/* --- Overview: verdict, facts and the one-IR-four-layers diagram ----------------------------- */

const DIAGRAM_LAYERS: readonly { readonly title: string; readonly detail: string }[] = [
  { title: "Cedar", detail: "policies" },
  { title: "Database", detail: "RLS" },
  { title: "Network", detail: "egress" },
  { title: "Data flow", detail: "taint labels" },
];

function Overview({ view }: { readonly view: FourLayerView }): JSX.Element {
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <MonoLabel>One IR → four layers</MonoLabel>
        <StatusPill tone={view.verdict.tone}>{view.verdict.text}</StatusPill>
      </div>
      <Facts className="mt-4">
        <Fact label="Security IR" mono copy={view.irId}>
          {view.irId}
        </Fact>
        <Fact label="Rules">{view.ruleCount}</Fact>
        <Fact label="Cedar policies">{view.cedar.policies.length}</Fact>
        <Fact label="Findings">{view.findings.length}</Fact>
      </Facts>
      <TableScroll label="One IR lowered to four layers" className="mt-5">
        <IrDiagram />
      </TableScroll>
    </Card>
  );
}

/**
 * The diagram is one SVG at a fixed intrinsic width, so its labels never shrink: on a phone it
 * scrolls inside its region, the page does not. Colours are the tokens, as classes.
 */
function IrDiagram(): JSX.Element {
  const boxHeight = 24;
  const gap = 8;
  const boxX = 320;
  const boxWidth = 232;
  const sourceX = 128;
  const sourceY = 64;
  return (
    <svg
      role="img"
      aria-label="One Security IR lowered to Cedar, Database, Network and Data flow"
      viewBox="0 0 560 128"
      width={560}
      height={128}
      className="block"
    >
      <rect x={8} y={44} width={120} height={40} rx={8} className="fill-accent" />
      <text
        x={68}
        y={69}
        textAnchor="middle"
        className="fill-accent-fg font-display text-sm font-semibold"
      >
        Security IR
      </text>
      {DIAGRAM_LAYERS.map((layer, index) => {
        const y = 4 + index * (boxHeight + gap);
        const midY = y + boxHeight / 2;
        return (
          <g key={layer.title}>
            <path
              d={`M${String(sourceX)} ${String(sourceY)} C 224 ${String(sourceY)}, 224 ${String(midY)}, ${String(boxX)} ${String(midY)}`}
              fill="none"
              strokeWidth={1.5}
              className="stroke-line-strong"
            />
            <rect
              x={boxX}
              y={y}
              width={boxWidth}
              height={boxHeight}
              rx={6}
              strokeWidth={1}
              className="fill-surface-2 stroke-line-strong"
            />
            <text
              x={boxX + 12}
              y={y + 16}
              className="fill-ink-strong font-display text-sm font-semibold"
            >
              {layer.title}
            </text>
            <text
              x={boxX + boxWidth - 12}
              y={y + 16}
              textAnchor="end"
              className="fill-ink-muted font-mono text-label"
            >
              {layer.detail}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

/* --- Enforcement matrix ----------------------------------------------------------------------- */

const LEGEND: readonly {
  readonly tone: StatusTone;
  readonly label: string;
  readonly meaning: string;
}[] = [
  { tone: "ok", label: "Full", meaning: "the layer enforces the rule on its own" },
  {
    tone: "warn",
    label: "Partial",
    meaning: "facts the layer cannot see were projected away, or grants are mixed",
  },
  { tone: "err", label: "None", meaning: "a deny the layer cannot honour soundly" },
  { tone: "neutral", label: "n/a", meaning: "the rule has no projection onto the layer" },
];

function EnforcementMatrix({ view }: { readonly view: FourLayerView }): JSX.Element {
  return (
    <div>
      <Card className="overflow-hidden" padded={false}>
        <TableScroll label="Enforcement matrix">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">
              Enforcement of each IR rule by Cedar, the database, the network and the data-flow
              layer
            </caption>
            <thead>
              <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                <th scope="col" className="px-5 py-3 font-medium">
                  Rule
                </th>
                {LAYER_COLUMNS.map((column) => (
                  <th key={column} scope="col" className="px-5 py-3 font-medium">
                    {LAYER_LABEL[column]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {view.matrix.length === 0 ? (
                <tr>
                  <td
                    colSpan={1 + LAYER_COLUMNS.length}
                    className="px-5 py-4 text-sm text-ink-muted"
                  >
                    This policy has no rules; every call is denied by default.
                  </td>
                </tr>
              ) : (
                view.matrix.map((row) => (
                  <tr
                    key={row.ruleId}
                    className="border-b border-line-soft align-top last:border-b-0"
                  >
                    <th scope="row" className="px-5 py-4 text-left font-normal">
                      <span className="block font-mono text-sm break-all text-ink-strong">
                        {row.ruleId}
                      </span>
                      <span className="mt-1 block text-sm text-ink-muted">
                        {row.effect} · {row.target}
                      </span>
                      {row.cedarPolicyIds.length === 0 ? null : (
                        <span className="mt-1 block font-mono text-sm text-ink-soft">
                          {row.cedarPolicyIds.join(", ")}
                        </span>
                      )}
                    </th>
                    {LAYER_COLUMNS.map((column) => {
                      const cell = ENFORCEMENT_CELL[row[column]];
                      return (
                        <td key={column} className="px-5 py-4">
                          <StatusPill tone={cell.tone} dot={cell.label !== "n/a"}>
                            {cell.label}
                          </StatusPill>
                        </td>
                      );
                    })}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </TableScroll>
      </Card>
      <ul className="mt-3 flex flex-wrap gap-x-6 gap-y-2 text-sm text-ink-muted">
        {LEGEND.map((entry) => (
          <li key={entry.label} className="flex items-center gap-2">
            <StatusPill tone={entry.tone} dot={entry.label !== "n/a"}>
              {entry.label}
            </StatusPill>
            <span>{entry.meaning}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/* --- Layer panels ----------------------------------------------------------------------------- */

/** A titled list inside a panel; renders nothing when there is nothing to list. */
function Lines({
  title,
  children,
  count,
}: {
  readonly title: string;
  readonly count: number;
  readonly children: ReactNode;
}): JSX.Element | null {
  if (count === 0) {
    return null;
  }
  return (
    <div className="mt-4 first:mt-0">
      <h4 className="text-label font-medium text-ink-soft uppercase">{title}</h4>
      <ul className="mt-1.5 divide-y divide-line-soft">{children}</ul>
    </div>
  );
}

function Sources({ ids }: { readonly ids: readonly string[] }): JSX.Element | null {
  if (ids.length === 0) {
    return null;
  }
  return <span className="font-mono text-sm break-all text-ink-soft">from {ids.join(", ")}</span>;
}

function CedarPanel({ view }: { readonly view: FourLayerView }): JSX.Element {
  const { cedar } = view;
  return (
    <div>
      <Lines title="Policies" count={cedar.policies.length}>
        {cedar.policies.map((policy) => (
          <li key={policy.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
            <span className="font-mono text-sm text-ink-strong">{policy.id}</span>
            <StatusPill tone={policy.effect === "permit" ? "accent" : "err"} dot={false}>
              {policy.effect}
            </StatusPill>
            <Sources ids={policy.ruleIds} />
          </li>
        ))}
      </Lines>
      <Facts className="mt-4">
        <Fact label="Schema">{view.cedar.schemaBytes} bytes, closed argument record</Fact>
        <Fact label="Default">deny: a call no permit names is refused</Fact>
      </Facts>
      <p className="mt-3 text-sm text-ink-muted">
        Policy text is not shown here. The ids above are the link back to the IR rules; the Cedar
        tab carries the text.
      </p>
    </div>
  );
}

const RLS_TONE: Readonly<Record<FourLayerView["database"]["tables"][number]["rls"], StatusTone>> = {
  forced: "ok",
  enabled: "warn",
  disabled: "err",
};

function DatabasePanel({ view }: { readonly view: FourLayerView }): JSX.Element {
  const { database } = view;
  return (
    <div>
      <Facts>
        <Fact label="Roles">{database.roles.length}</Fact>
        <Fact label="Tables">{database.tables.length}</Fact>
        <Fact label="Grants">{database.grants.length}</Fact>
        <Fact label="Row policies">{database.rowPolicies.length}</Fact>
        <Fact label="Revokes">{database.revokes.length}</Fact>
      </Facts>
      {database.tables.length === 0 ? (
        <p className="mt-4 text-sm text-ink-muted">
          This policy declares no datasets, so the database layer has nothing to protect: roles and
          session facts only.
        </p>
      ) : null}
      <div className="mt-4">
        <Lines title="Roles" count={database.roles.length}>
          {database.roles.map((role) => (
            <li key={role.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm text-ink-strong">{role.id}</span>
              {role.labels.length === 0 ? (
                <span className="text-sm text-ink-muted">every agent</span>
              ) : (
                role.labels.map((label) => (
                  <StatusPill key={label} tone="neutral" dot={false}>
                    {label}
                  </StatusPill>
                ))
              )}
            </li>
          ))}
        </Lines>
        <Lines title="Session facts" count={database.sessionFacts.length}>
          {database.sessionFacts.map((fact) => (
            <li key={fact.fact} className="py-2.5 font-mono text-sm text-ink-strong">
              {fact.fact} → {fact.setting} <span className="text-ink-muted">({fact.type})</span>
            </li>
          ))}
        </Lines>
        <Lines title="Tables" count={database.tables.length}>
          {database.tables.map((table) => (
            <li key={table.name} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm text-ink-strong">{table.name}</span>
              <StatusPill tone={RLS_TONE[table.rls]}>RLS {table.rls}</StatusPill>
            </li>
          ))}
        </Lines>
        <Lines title="Grants" count={database.grants.length}>
          {database.grants.map((grant, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">{grant.text}</span>
              <Sources ids={grant.sources} />
            </li>
          ))}
        </Lines>
        <Lines title="Row policies" count={database.rowPolicies.length}>
          {database.rowPolicies.map((policy, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">{policy.text}</span>
              <Sources ids={policy.sources} />
            </li>
          ))}
        </Lines>
        <Lines title="Revokes" count={database.revokes.length}>
          {database.revokes.map((revoke, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">{revoke.text}</span>
              <Sources ids={revoke.sources} />
            </li>
          ))}
        </Lines>
      </div>
    </div>
  );
}

function NetworkPanel({ view }: { readonly view: FourLayerView }): JSX.Element {
  const { network } = view;
  return (
    <div>
      <Facts>
        <Fact label="Default action">
          <StatusPill tone="accent">deny</StatusPill>
        </Fact>
        <Fact label="Permits">{network.permits.length}</Fact>
        <Fact label="Restrictions">{network.restrictions.length}</Fact>
        <Fact label="Withheld">{network.withheld.length}</Fact>
      </Facts>
      {network.permits.length === 0 && network.withheld.length === 0 ? (
        <p className="mt-4 text-sm text-ink-muted">
          The vocabulary declares no endpoints; nothing is open and the default is deny.
        </p>
      ) : null}
      <div className="mt-4">
        <Lines title="Permits" count={network.permits.length}>
          {network.permits.map((permit, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">
                {permit.tool} → {permit.destination}
              </span>
              <StatusPill tone="neutral" dot={false}>
                {permit.zone}
              </StatusPill>
              <Sources ids={[permit.rule]} />
            </li>
          ))}
        </Lines>
        <Lines title="Restrictions" count={network.restrictions.length}>
          {network.restrictions.map((restriction, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm text-ink-strong">{restriction.tool}</span>
              <span className="text-sm text-ink-muted">every destination closed while</span>
              <Sources ids={[restriction.rule]} />
            </li>
          ))}
        </Lines>
        <Lines title="Withheld" count={network.withheld.length}>
          {network.withheld.map((entry, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">
                {entry.tool} · {entry.endpoint}
              </span>
              <StatusPill tone="warn" dot={false}>
                {entry.reason}
              </StatusPill>
            </li>
          ))}
        </Lines>
      </div>
    </div>
  );
}

function DataFlowPanel({ view }: { readonly view: FourLayerView }): JSX.Element {
  const { dataFlow } = view;
  return (
    <div>
      <Facts>
        <Fact label="Default action">
          <StatusPill tone="accent">deny</StatusPill>
        </Fact>
        <Fact label="Labels">
          <span className="flex flex-wrap gap-1.5">
            {dataFlow.labels.map((label) => (
              <StatusPill key={label} tone="neutral" dot={false}>
                {label}
              </StatusPill>
            ))}
          </span>
        </Fact>
        <Fact label="Flows">{dataFlow.flows.length}</Fact>
      </Facts>
      <div className="mt-4">
        <Lines title="Sinks" count={dataFlow.sinks.length}>
          {dataFlow.sinks.map((sink) => (
            <li key={sink.sink} className="py-2.5 font-mono text-sm text-ink-strong">
              {sink.sink} <span className="text-ink-muted">· {sink.contents}</span>
            </li>
          ))}
        </Lines>
        <Lines title="Admissible flows" count={dataFlow.flows.length}>
          {dataFlow.flows.map((flow, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm break-all text-ink-strong">
                {flow.label} → {flow.sink} {flow.via}
              </span>
              <Sources ids={flow.sources} />
            </li>
          ))}
        </Lines>
      </div>
      <TableScroll label="Labels by sink" className="mt-4 rounded-lg border border-line">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Which data class may reach which sink</caption>
          <thead>
            <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
              <th scope="col" className="px-4 py-2.5 font-medium">
                Label
              </th>
              {dataFlow.sinks.map((sink) => (
                <th key={sink.sink} scope="col" className="px-4 py-2.5 font-medium">
                  {sink.sink}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {dataFlow.matrix.map((row) => (
              <tr key={row.label} className="border-b border-line-soft last:border-b-0">
                <th
                  scope="row"
                  className="px-4 py-2.5 text-left font-mono text-sm font-normal text-ink-strong"
                >
                  {row.label}
                </th>
                {row.cells.map((cell) => (
                  <td key={cell.sink} className="px-4 py-2.5 text-sm">
                    {cell.allowed ? (
                      <>
                        <span aria-hidden="true" className="text-success-fg">
                          ✓
                        </span>
                        <span className="sr-only">allowed</span>
                      </>
                    ) : (
                      <>
                        <span aria-hidden="true" className="text-ink-dim">
                          ✗
                        </span>
                        <span className="sr-only">denied</span>
                      </>
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      <p className="mt-3 text-sm text-ink-muted">
        The audit log receives digests, never data; a flow into it is a flow of a hash.
      </p>
    </div>
  );
}

/* --- Cross-layer check ------------------------------------------------------------------------ */

function CrossLayerCard({ view }: { readonly view: FourLayerView }): JSX.Element {
  return (
    <Card>
      <Facts>
        <Fact label="Consistent">
          <StatusPill tone={view.consistent ? "ok" : "err"}>
            {view.consistent ? "yes" : "no"}
          </StatusPill>
        </Fact>
        <Fact label="Fully enforced">
          <StatusPill tone={view.fullyEnforced ? "ok" : "warn"}>
            {view.fullyEnforced ? "yes" : "no"}
          </StatusPill>
        </Fact>
        <Fact label="Findings">{view.findings.length}</Fact>
      </Facts>
      {view.findings.length === 0 ? (
        <Alert tone="success" className="mt-4">
          No findings: every layer is exactly the IR&apos;s projection onto it
          {view.fullyEnforced
            ? ", and every rule is enforced in full wherever a layer can see it."
            : ". Some rules are only partly visible to a layer; the matrix says which."}
        </Alert>
      ) : (
        <ul className="mt-4 divide-y divide-line-soft" data-testid="cross-layer-findings">
          {view.findings.map((finding, index) => (
            <li key={index} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
              <span className="font-mono text-sm text-ink-strong">{finding.code}</span>
              <StatusPill tone="neutral" dot={false}>
                {finding.layer}
              </StatusPill>
              <span className="font-mono text-sm break-all text-ink-muted">
                {finding.path} · {finding.detail}
              </span>
              <Sources ids={finding.ruleIds} />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
