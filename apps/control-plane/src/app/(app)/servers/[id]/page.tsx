import { SourceBadge } from "@mcpshield/ui/components/badge";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { Section } from "@mcpshield/ui/components/section";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { AuditVerify } from "@/components/audit-verify";
import { LiveFeed } from "@/components/live-feed";
import { Unavailable, UNAVAILABLE_REASON } from "@/components/unavailable";
import { getBackend, type LiveAuditHead, type Sourced } from "@/lib/backend";
import {
  summariseDecisions,
  type DecisionOutcome,
  type DecisionRow,
  type DecisionsRead,
} from "@/lib/decisions";
import {
  counterTotal,
  counterView,
  endpointStatus,
  manifestView,
  mechanismRows,
  SERVER_NAME,
  type CounterRow,
  type EndpointStatus,
  type ManifestView,
  type MechanismRow,
} from "@/lib/live-server";
import { getLiveMcpServer, getLiveServerOutcome, type LiveMcpServer } from "@/lib/mcp-server";
import { LIVE_SERVER_ID, utcInstant } from "@/lib/policies";

export const metadata: Metadata = { title: "Live server" };

/** Read on every request; the live feed re-renders this page every 2 s. */
export const dynamic = "force-dynamic";

/**
 * The live MCP endpoint, as it is.
 *
 * Opening this screen asks for the server, so it asks for it: `getLiveMcpServer()` is fired and not
 * awaited, and the page renders from the free snapshot. Awaiting would make the first view wait on
 * a real compiler run, an Ed25519 manifest seal, a Cedar worker thread and a Postgres pool; firing
 * it and letting the two-second feed pick the result up costs the operator nothing and claims
 * nothing while it is building.
 */
export default async function LiveServerPage({
  params,
}: {
  readonly params: Promise<{ readonly id: string }>;
}): Promise<JSX.Element> {
  // One deployed server, one id. A registry of servers arrives with deploy.
  if ((await params).id !== LIVE_SERVER_ID) {
    notFound();
  }

  const outcome = getLiveServerOutcome();
  if (outcome.kind === "building") {
    // Never rejects by contract, and the result is memoised for the process, so a failed build does
    // not retry per view. The `catch` is here because a floating promise must not be unobserved.
    void getLiveMcpServer().catch(() => undefined);
  }
  const live = outcome.kind === "running" ? outcome.live : undefined;

  const backend = getBackend();
  const [decisions, audit] = await Promise.all([backend.decisions(), backend.auditHead()]);
  const status = endpointStatus(outcome);

  return (
    <>
      <ScreenHeader
        title={SERVER_NAME}
        subtitle={
          status.runningFor === undefined
            ? "The policy-enforced MCP endpoint of this deployment."
            : `Serving for ${status.runningFor}.`
        }
        {...(live === undefined ? {} : { mono: live.irId })}
        actions={
          <>
            <StatusPill tone={status.tone}>{status.label}</StatusPill>
            <LiveFeed />
          </>
        }
      />

      <div className="grid gap-6 px-5 py-6 sm:px-8 lg:px-10 lg:py-8 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="flex min-w-0 flex-col gap-6">
          <Endpoint status={status} live={live} />
          {live === undefined ? null : <Executors view={manifestView(live)} />}
          <Protections rows={mechanismRows(outcome)} serving={status.serving} />
          {live === undefined ? null : <Counters live={live} />}
          <Decisions loaded={decisions} />
        </div>

        <aside className="flex min-w-0 flex-col gap-6">
          <AuditCard audit={audit} />
          <Controls />
        </aside>
      </div>
    </>
  );
}

/** The rule the endpoint compiles, in the operator's own words, and where it came from. */
function Endpoint({
  status,
  live,
}: {
  readonly status: EndpointStatus;
  readonly live: LiveMcpServer | undefined;
}): JSX.Element {
  return (
    <Section
      title="The rule this endpoint enforces"
      actions={
        live === undefined ? undefined : (
          // In this version the endpoint compiles the application's own sample rule, not a version
          // of the register. The badge says so where the rule is read.
          <SourceBadge
            source="sample"
            note="The sample rule built into this version of the application. The register's versions are not deployed to the endpoint yet."
          />
        )
      }
    >
      <Card>
        {live === undefined ? (
          <p className="max-w-[80ch] text-body text-ink-muted">
            {status.state === "building"
              ? "The endpoint is being built: it compiles the rule, lowers it to four layers, seals a tool manifest and starts a policy worker. This screen fills in as soon as that finishes."
              : "The endpoint could not be built, so there is no rule being enforced and no tool that can be executed. Nothing on this screen is standing in for that."}
          </p>
        ) : (
          <>
            <p className="max-w-[80ch] font-display text-h3 font-normal text-ink-strong">
              {live.evidence.requirement}
            </p>
            <Facts className="mt-5 border-t border-line-soft pt-4">
              <Fact label="Policy address" mono>
                {live.irId}
              </Fact>
              <Fact label="Cedar policies">
                {String(Object.keys(live.evidence.bundle.policies).length)}
              </Fact>
              <Fact label="Tools in the manifest">
                {String(live.evidence.manifest.spec.tools.length)}
              </Fact>
            </Facts>
          </>
        )}
        {status.detail === undefined ? null : (
          <p
            data-testid="endpoint-detail"
            className={cn(
              "mt-4 text-sm",
              status.state === "unavailable" ? "text-err-fg" : "text-ink-muted",
            )}
          >
            {status.detail}
          </p>
        )}
      </Card>
    </Section>
  );
}

/** The signed manifest, as it stands. Nothing here is derived or reworded. */
function Executors({ view }: { readonly view: ManifestView }): JSX.Element {
  return (
    <Section
      title="What it may execute"
      note="The signed manifest names an executor for every tool, and the endpoint refuses to start unless the manifest matches this policy and this compiled bundle. A tool listed here is not a permitted one: the policy decides every call."
    >
      <Card className="overflow-hidden" padded={false}>
        <TableScroll label="Tools in the signed manifest">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">Tools in the signed manifest</caption>
            <thead>
              <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                <th scope="col" className="px-5 py-3 font-medium">
                  Tool
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Executor
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Arguments
                </th>
                <th scope="col" className="px-5 py-3 font-medium">
                  Reaches
                </th>
              </tr>
            </thead>
            <tbody>
              {view.tools.map((tool) => (
                <tr
                  key={tool.tool}
                  data-testid="manifest-tool"
                  className="border-b border-line-soft align-top last:border-b-0"
                >
                  <td className="px-5 py-4 font-mono text-sm text-ink-strong">{tool.tool}</td>
                  <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                    {tool.implementation}
                  </td>
                  <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                    {tool.arguments.length === 0 ? "–" : tool.arguments.join(", ")}
                  </td>
                  <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                    {tool.endpoints.length === 0 && tool.effects.length === 0
                      ? "nothing declared"
                      : [...tool.endpoints, ...tool.effects].join(" · ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
        <Facts className="border-t border-line bg-surface-2 px-5 py-3.5">
          <Fact label="Sealed">{utcInstant(view.sealedAt)}</Fact>
          <Fact label="Signing key" mono>
            {view.keyId ?? "not signed"}
          </Fact>
          <Fact label="Bundle digest" mono>
            {view.bundleDigest.slice(0, 16)}
          </Fact>
        </Facts>
      </Card>
    </Section>
  );
}

/** The four mechanisms, each named with the domain it closes. */
const CONFIGURED: Readonly<
  Record<MechanismRow["configured"], { label: string; tone: "ok" | "neutral" | "err" }>
> = {
  yes: { label: "configured", tone: "ok" },
  no: { label: "not configured", tone: "err" },
  unknown: { label: "unknown", tone: "neutral" },
};

function Protections({
  rows,
  serving,
}: {
  readonly rows: readonly MechanismRow[];
  readonly serving: boolean;
}): JSX.Element {
  return (
    <Section
      title="What protects it"
      note="These four are set together when the endpoint is composed, and the composition refuses to be built without all of them, so this is one fact about one server rather than four independent ones. Configured is all it says: a worker that is not serving refuses every call, and these would still read as configured."
    >
      <Card>
        <ul className="flex flex-col gap-4">
          {rows.map((row) => (
            <li
              key={row.domain}
              data-testid="mechanism"
              data-configured={row.configured}
              className="flex flex-wrap gap-x-4 gap-y-2 sm:flex-nowrap"
            >
              <MonoLabel className="w-8 shrink-0 pt-0.5">{row.domain}</MonoLabel>
              <div className="min-w-0 flex-1 basis-48">
                <div className="text-body font-medium text-ink-strong">{row.label}</div>
                <div className="mt-0.5 text-sm text-ink-muted">{row.detail}</div>
              </div>
              <StatusPill tone={CONFIGURED[row.configured].tone} className="mt-0.5 shrink-0">
                {CONFIGURED[row.configured].label}
              </StatusPill>
            </li>
          ))}
        </ul>
        {serving ? null : (
          <p
            data-testid="not-serving-note"
            className="mt-5 border-t border-line-soft pt-4 text-sm text-warn-fg"
          >
            The endpoint is not serving, so none of these is protecting anything right now. They
            describe what it was built with.
          </p>
        )}
      </Card>
    </Section>
  );
}

function CounterList({ rows }: { readonly rows: readonly CounterRow[] }): JSX.Element {
  return (
    <ul className="flex flex-col gap-1.5">
      {rows.map((row) => (
        <li key={row.label} className="flex items-baseline justify-between gap-4 font-mono text-sm">
          <span className="text-cosmos-text-muted">{row.label}</span>
          <span className="tabular-nums">{row.value}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * The counters the composition keeps.
 *
 * Four of them, cumulative for the life of the process except the gauge. There is no rate here and
 * no latency, because a snapshot carries no timestamps and no agent event carries a duration; and
 * there is no "blocked", because a policy deny is written to the audit chain and counted nowhere.
 */
function Counters({ live }: { readonly live: LiveMcpServer }): JSX.Element {
  const view = counterView(live.metrics.snapshot());
  return (
    <Section
      title="What it has handled"
      note="Counted since this process built the endpoint. A request turned away at admission leaves no audit record by design, which is why it is counted here; a call the policy refused is the other way round, recorded in the chain and in none of these numbers."
    >
      <div className="grid gap-4 sm:grid-cols-3">
        <MetricTile
          label="Admitted"
          value={String(counterTotal(view.admitted))}
          hint="requests the bounds let through"
        />
        <MetricTile
          label="Turned away"
          value={String(counterTotal(view.rejected))}
          tone={counterTotal(view.rejected) > 0 ? "err" : "ink"}
          hint="at admission, before any decision"
        />
        <MetricTile
          label="In flight"
          value={String(counterTotal(view.inFlight))}
          hint="admitted and not yet settled"
        />
      </div>
      <CosmosPanel className="mt-4 p-5 sm:p-6">
        <MonoLabel tone="cosmos">How calls ended</MonoLabel>
        <div className="mt-3 grid gap-x-10 gap-y-1.5 sm:grid-cols-2">
          <CounterList rows={view.outcomes} />
          <div>
            <CounterList rows={view.admitted} />
            <div className="mt-3 border-t border-cosmos-line pt-3">
              <CounterList rows={view.rejected} />
            </div>
          </div>
        </div>
        <p className="mt-4 text-sm text-cosmos-text-muted">
          No rate and no response time: the counters carry no timestamps, and no audit event carries
          a duration. Both would have to be measured before they could be shown.
        </p>
      </CosmosPanel>
    </Section>
  );
}

const OUTCOME_LABEL: Readonly<Record<DecisionOutcome["kind"], string>> = {
  ok: "ran",
  error: "failed",
  denied: "refused",
  ran_then_denied: "ran, then refused",
  pending: "no result yet",
};

function outcomeText(outcome: DecisionOutcome): string {
  if (outcome.kind !== "error") {
    return OUTCOME_LABEL[outcome.kind];
  }
  // A row whose own code could not be read says so, rather than borrowing a real code.
  return outcome.code === undefined
    ? `${OUTCOME_LABEL.error} · code unreadable`
    : `${OUTCOME_LABEL.error} · ${outcome.code}`;
}

/** One row per request the chain records, decided or refused before a decision. */
function DecisionsTable({ rows }: { readonly rows: readonly DecisionRow[] }): JSX.Element {
  return (
    <Card className="overflow-hidden" padded={false}>
      <TableScroll label="Recent requests">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Recent requests</caption>
          <thead>
            <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
              <th scope="col" className="px-5 py-3 font-medium">
                When
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Who asked
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Tool
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Our answer
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Result
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.requestId}
                data-testid="decision-row"
                data-decision={row.kind === "undecided" ? "none" : row.decision}
                className={cn(
                  "border-b border-line-soft align-top last:border-b-0",
                  row.kind === "decided" && row.decision === "deny" && "bg-err-bg/40",
                  row.kind === "undecided" && "bg-warn-bg/40",
                )}
              >
                <td className="px-5 py-4 font-mono text-sm whitespace-nowrap text-ink-muted">
                  {utcInstant(row.at)}
                </td>
                <td className="px-5 py-4">
                  {row.kind === "decided" ? (
                    <>
                      <div className="font-mono text-sm text-ink-strong">{row.agentId}</div>
                      <div className="mt-0.5 text-sm text-ink-muted">
                        {row.onBehalfOf === undefined ? "no user named" : `for ${row.onBehalfOf}`}
                      </div>
                    </>
                  ) : (
                    // `upstream_error` carries no agent id, so the chain genuinely does not know who
                    // this was. Naming anyone here would be the screen filling in a blank.
                    <div className="text-sm text-ink-muted">not recorded</div>
                  )}
                </td>
                <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                  {row.toolName === "" ? "–" : row.toolName}
                </td>
                <td className="px-5 py-4">
                  {row.kind === "decided" ? (
                    <>
                      <StatusPill tone={row.decision === "allow" ? "ok" : "err"}>
                        {row.decision === "allow" ? "allowed" : "refused"}
                      </StatusPill>
                      {row.code === undefined && row.reasons.length === 0 ? null : (
                        <div className="mt-1.5 font-mono text-sm text-ink-dim">
                          {[row.code, ...row.reasons].filter(Boolean).join(" · ")}
                        </div>
                      )}
                    </>
                  ) : (
                    <>
                      <StatusPill tone="warn">no decision</StatusPill>
                      <div className="mt-1.5 text-sm text-ink-dim">
                        {/*
                         * An error is the real pre-decision failure: identity, the PDP itself or the
                         * quota. Anything else with no `authorize` of its own is a row the chain is
                         * missing, which is a different statement and worth seeing as one.
                         */}
                        {row.outcome.kind === "error"
                          ? "turned away before the policy was consulted"
                          : "the chain holds no decision for this request"}
                      </div>
                    </>
                  )}
                </td>
                <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                  {outcomeText(row.outcome)}
                  {row.outOfOrder ? (
                    <span className="mt-1 block text-sm text-warn-fg">written out of order</span>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
    </Card>
  );
}

function Decisions({ loaded }: { readonly loaded: Sourced<DecisionsRead> }): JSX.Element {
  if (loaded.source === "unavailable") {
    return (
      <Section title="Recent decisions">
        <Unavailable title="The audit chain is unavailable" reason={loaded.reason} level={3}>
          It shows nothing rather than sample calls, because a list of decisions nobody made is
          worse than an empty one.
        </Unavailable>
      </Section>
    );
  }
  const { rows, unreadable } = loaded.data;
  const summary = summariseDecisions(rows);
  return (
    <Section
      title="Recent decisions"
      note="Read from the audit chain, newest first, and from the whole chain: every composition of this deployment writes to one chain, and a row does not say which one made the call. The chain holds who asked, what they asked for and what the policy answered; it holds no display names, no response times, and not the branch, hour or data class the decision turned on. A request turned away at admission never reaches the chain at all, so this is not a census of attempts. A call can be written out of order when an audit write commits late, and a row says so when it was."
    >
      {rows.length === 0 ? (
        <Card>
          <h3 className="font-display text-h3 font-bold text-ink-strong">No requests yet</h3>
          <p className="mt-2 max-w-[80ch] text-body text-ink-muted">
            The chain holds no request from an agent, decided or otherwise. One appears here as soon
            as the endpoint is asked for something, whether the policy allows it, refuses it, or
            never sees it because identity or the quota turned it away first.
          </p>
        </Card>
      ) : (
        <>
          <p className="mb-3 text-sm text-ink-muted">
            Of the last {summary.total} {summary.total === 1 ? "request" : "requests"}:{" "}
            <b className="font-semibold text-ink-strong">{summary.allowed} allowed</b>,{" "}
            <b className="font-semibold text-ink-strong">{summary.denied} refused</b>
            {summary.undecided === 0 ? null : (
              <>
                ,{" "}
                <b className="font-semibold text-ink-strong">
                  {summary.undecided} turned away before a decision
                </b>
              </>
            )}
            . Of these, not of the whole chain: nothing in the chain is indexed by what the policy
            decided, so counting all of it would mean reading all of it.
            {unreadable === 0 ? null : (
              <>
                {" "}
                <b className="font-semibold text-err-fg" data-testid="unreadable-rows">
                  {unreadable} {unreadable === 1 ? "row" : "rows"} could not be read
                </b>{" "}
                and are not in that count.
              </>
            )}
          </p>
          <DecisionsTable rows={rows} />
        </>
      )}
    </Section>
  );
}

function AuditCard({ audit }: { readonly audit: Sourced<LiveAuditHead> }): JSX.Element {
  return (
    <Card data-testid="audit-card-wrapper">
      <div data-testid="audit-card" data-source={audit.source}>
        <MonoLabel>Audit log</MonoLabel>
        <p className="mt-2 text-sm text-ink-muted">
          Every decision is written to a chain nobody can edit without it showing, not even the
          owner of the database.
        </p>
        {audit.source === "unavailable" ? (
          <p className="mt-4 text-sm text-err-fg">
            The chain is unavailable. {UNAVAILABLE_REASON[audit.reason]} No head, and nothing to
            verify.
          </p>
        ) : audit.data === null ? (
          <p className="mt-4 text-sm text-ink-muted">The chain has no entries yet.</p>
        ) : (
          <Facts className="mt-4 flex-col gap-3">
            <Fact label="Entries recorded">{audit.data.entries.toString()}</Fact>
            <Fact label="Last entry fingerprint" mono>
              {audit.data.fingerprint}
            </Fact>
          </Facts>
        )}
        <div className="mt-5 border-t border-line-soft pt-4">
          <AuditVerify />
        </div>
      </div>
    </Card>
  );
}

/** Two controls with nothing behind them, and they say so rather than pretending. */
function Controls(): JSX.Element {
  return (
    <Card>
      <MonoLabel>Not wired yet</MonoLabel>
      <div className="mt-3 flex flex-col gap-2">
        {["Pause the endpoint", "Rotate the signing key"].map((label) => (
          <button
            key={label}
            type="button"
            aria-disabled="true"
            className={cn(
              buttonClassName({ variant: "secondary", block: true }),
              "cursor-not-allowed justify-start text-ink-dim opacity-80 hover:border-line-strong",
            )}
          >
            {label}
          </button>
        ))}
      </div>
      <p className="mt-3 text-sm text-ink-muted">
        There is no runtime manager to pause and no keystore to rotate against. Both arrive with
        deploy; until then these do nothing and are marked as doing nothing.
      </p>
    </Card>
  );
}
