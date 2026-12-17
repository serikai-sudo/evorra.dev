import { OFAC_SDN_ENTRY_COUNT, OFAC_SDN_SNAPSHOT_DATE } from "@mcpshield/admission";
import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import { Tooltip } from "@mcpshield/ui/components/tooltip";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import Link from "next/link";
import type { JSX, ReactNode } from "react";

import { ManualDecision, RunOrchestrate } from "@/components/admission-actions";
import { Unavailable } from "@/components/unavailable";
import { ADMISSION_POLICIES, ADMISSION_POLICY_ID } from "@/lib/admission-engine";
import type { Sourced } from "@/lib/backend";
import { utcInstant } from "@/lib/instant";
import {
  ADMISSION_TABS,
  AUDIT_PLACEHOLDER,
  ROUTING_LABEL,
  SIGNAL_STATUS_TONE,
  STATUS_LABEL,
  STATUS_TONE,
  TAB_LABEL,
  admissionsHref,
  ageText,
  isOpen,
  mayRunPipeline,
  payloadText,
  queueStatus,
  routingText,
  signalKindLabel,
  signalStatus,
  signalTone,
  type AdmissionFilter,
  type AdmissionRow,
  type AdmissionTab,
  type PdpView,
  type Routing,
  type SignalRow,
} from "@/lib/admissions-view";

/**
 * The right half of the screen: one application, its five tabs, and what may be done with it.
 * Server-rendered; the tabs are links, so the chosen tab is in the address and survives a reload.
 */

function instant(value: Date | null): string {
  return value === null ? "none" : utcInstant(value.toISOString());
}

export function AdmissionDetail({
  application,
  signals,
  pdp,
  tab,
  filter,
  search,
  now,
  mayDecide,
}: {
  readonly application: AdmissionRow;
  readonly signals: Sourced<readonly SignalRow[]>;
  readonly pdp: PdpView;
  readonly tab: AdmissionTab;
  readonly filter: AdmissionFilter;
  readonly search: string | undefined;
  readonly now: number;
  /** Admin on the reviewer list. Below it the two manual cards are shown disabled. */
  readonly mayDecide: boolean;
}): JSX.Element {
  const liveSignals =
    signals.source === "live" ? signals.data.filter((s) => s.supersededAt === null).length : 0;
  const status = queueStatus({ ...application, liveSignals });
  const open = isOpen(application.state);
  const runnable = mayRunPipeline(application);
  const routing = pdp.kind === "evaluated" && open ? pdp.routing : undefined;

  return (
    <section
      aria-labelledby="admission-title"
      data-testid="admission-detail"
      data-application-id={application.id}
      data-state={application.state}
      className="min-w-0 flex-1"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line px-5 py-5 sm:px-8 lg:px-8">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-sm text-ink-muted">
            <span className="rounded-md bg-surface-2 px-2 py-0.5 font-mono text-sm text-ink">
              {application.id}
            </span>
            <span>applied {ageText(application.createdAt, now)} ago</span>
          </div>
          <h2
            id="admission-title"
            className="mt-2 font-display text-h2 font-bold break-words text-ink-strong"
          >
            {application.orgLegalName}
          </h2>
          <div className="mt-2 flex flex-wrap gap-2">
            {status === undefined ? (
              <StatusPill tone="err">Unreadable</StatusPill>
            ) : (
              <StatusPill tone={STATUS_TONE[status]}>{STATUS_LABEL[status]}</StatusPill>
            )}
            {routing !== undefined && routing.kind === "deferred" ? (
              <StatusPill tone="warn" dot={false}>
                {ROUTING_LABEL[routing.reason]}
              </StatusPill>
            ) : null}
          </div>
        </div>
        {runnable ? <RunOrchestrate applicationId={application.id} /> : null}
      </div>

      <nav
        aria-label="Application"
        className="flex gap-1 overflow-x-auto border-b border-line px-5 sm:px-8"
      >
        {ADMISSION_TABS.map((which) => (
          <Link
            key={which}
            href={admissionsHref({ id: application.id, tab: which, filter, q: search })}
            aria-current={which === tab ? "page" : undefined}
            data-testid={`admission-tab-${which}`}
            className={cn(
              "-mb-px border-b-2 px-3 py-3 text-body font-semibold whitespace-nowrap",
              which === tab
                ? "border-accent text-accent-strong"
                : "border-transparent text-ink-muted hover:text-ink-strong",
              focusRing,
            )}
          >
            {TAB_LABEL[which]}
          </Link>
        ))}
      </nav>

      <div className="px-5 py-6 sm:px-8" data-testid={`admission-panel-${tab}`}>
        {tab === "overview" ? <OverviewTab application={application} /> : null}
        {tab === "signals" ? <SignalsTab signals={signals} now={now} /> : null}
        {tab === "pdp" ? <PdpTab pdp={pdp} open={open} /> : null}
        {tab === "actions" ? (
          <ActionsTab application={application} open={open} mayDecide={mayDecide} />
        ) : null}
        {tab === "audit" ? (
          <Card>
            <p data-testid="admission-audit-placeholder" className="text-body text-ink-muted">
              {AUDIT_PLACEHOLDER}
            </p>
          </Card>
        ) : null}
      </div>
    </section>
  );
}

function OverviewTab({ application }: { readonly application: AdmissionRow }): JSX.Element {
  const rows: readonly (readonly [string, string, boolean])[] = [
    ["id", application.id, true],
    ["applicant_sub", application.applicantSub, true],
    ["org_legal_name", application.orgLegalName, false],
    ["org_country", application.orgCountry, true],
    ["org_identifier_type", application.orgIdentifierType, true],
    ["org_identifier_value", application.orgIdentifierValue, true],
    ["requested_workspace_slug", application.requestedWorkspaceSlug, true],
    ["state", application.state, true],
    ["decision_outcome", application.decisionOutcome ?? "none", true],
    ["decided_at", instant(application.decidedAt), true],
    ["provisioned_workspace_id", application.provisionedWorkspaceId ?? "none", true],
    ["created_at", instant(application.createdAt), true],
    ["expires_at", instant(application.expiresAt), true],
  ];
  return (
    <Card>
      <Facts layout="rows">
        {rows.map(([label, value, mono]) => (
          <Fact key={label} label={label} mono={mono} row>
            {value}
          </Fact>
        ))}
      </Facts>
    </Card>
  );
}

function SignalsTab({
  signals,
  now,
}: {
  readonly signals: Sourced<readonly SignalRow[]>;
  readonly now: number;
}): JSX.Element {
  if (signals.source !== "live") {
    return (
      <Unavailable
        title="The readings are unavailable"
        reason={signals.source === "unavailable" ? signals.reason : "not_configured"}
      />
    );
  }
  return (
    <div className="flex flex-col gap-4">
      <Alert tone="warn" data-testid="ofac-snapshot-note">
        The sanctions screening runs against a built-in snapshot of {String(OFAC_SDN_ENTRY_COUNT)}{" "}
        listings taken {OFAC_SDN_SNAPSHOT_DATE}, not the full OFAC list of roughly 17,000. A{" "}
        <span className="font-mono">no_match</span> here is not a clearance.
      </Alert>
      {signals.data.length === 0 ? (
        <Card>
          <p data-testid="signals-empty" className="text-body text-ink-muted">
            No readings yet. Re-run the pipeline to take them.
          </p>
        </Card>
      ) : (
        <Card padded={false}>
          <TableScroll label="Signals">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-line">
                  {["Kind", "Outcome", "Source", "Collected", "Status", "Payload"].map((h) => (
                    <th
                      key={h}
                      scope="col"
                      className="px-4 py-2.5 font-mono text-label text-ink-soft uppercase"
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {signals.data.map((signal) => {
                  const which = signalStatus(signal, now);
                  return (
                    <tr
                      key={signal.id}
                      data-testid="signal-row"
                      data-kind={signal.signalKind}
                      data-outcome={signal.outcome}
                      className="border-b border-line-soft align-top"
                    >
                      <td className="px-4 py-3 text-sm text-ink">
                        {signalKindLabel(signal.signalKind)}
                      </td>
                      <td className="px-4 py-3">
                        <StatusPill tone={signalTone(signal.outcome)}>{signal.outcome}</StatusPill>
                      </td>
                      <td className="px-4 py-3 font-mono text-sm break-all text-ink-muted">
                        {signal.source}
                      </td>
                      <td className="px-4 py-3 font-mono text-sm whitespace-nowrap text-ink-muted">
                        {instant(signal.collectedAt)}
                      </td>
                      <td className="px-4 py-3">
                        <StatusPill tone={SIGNAL_STATUS_TONE[which]}>{which}</StatusPill>
                      </td>
                      <td className="px-4 py-3">
                        <pre className="max-w-[48ch] overflow-x-auto rounded-md bg-surface-2 p-2 font-mono text-sm text-ink">
                          {payloadText(signal.payload)}
                        </pre>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableScroll>
        </Card>
      )}
    </div>
  );
}

function routingTone(routing: Routing): "success" | "err" | "warn" {
  if (routing.kind === "deferred") return "warn";
  return routing.outcome === "auto_approve" ? "success" : "err";
}

function CodeBlock({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <div className="min-w-0">
      <MonoLabel className="mb-2">{label}</MonoLabel>
      <pre className="overflow-x-auto rounded-lg border border-line bg-surface-2 p-3 font-mono text-sm text-ink">
        {children}
      </pre>
    </div>
  );
}

function PdpTab({ pdp, open }: { readonly pdp: PdpView; readonly open: boolean }): JSX.Element {
  return (
    <div className="flex flex-col gap-5">
      <p className="max-w-[80ch] text-sm text-ink-muted" data-testid="pdp-reevaluated-note">
        Re-evaluated now from the active signals. The orchestrator records the outcome it routed to,
        not the policy engine&apos;s answer, so this tab asks the engine again with the readings on
        record.
      </p>
      <div className="grid gap-5 2xl:grid-cols-2">
        <div className="min-w-0">
          <MonoLabel className="mb-2">Policy · {ADMISSION_POLICY_ID}</MonoLabel>
          <pre
            data-testid="pdp-policy-source"
            className="overflow-x-auto rounded-lg bg-code-bg p-4 font-mono text-sm text-code-text"
          >
            {ADMISSION_POLICIES[ADMISSION_POLICY_ID]}
          </pre>
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          {pdp.kind === "evaluated" ? (
            <>
              <CodeBlock label="Application attributes">
                {JSON.stringify(pdp.attrs, null, 2)}
              </CodeBlock>
              <CodeBlock label="Request">{JSON.stringify(pdp.request, null, 2)}</CodeBlock>
            </>
          ) : (
            <Card>
              <p data-testid="pdp-no-decision" className="text-body text-ink-muted">
                {pdp.kind === "no_signals"
                  ? "There is no fresh reading of both kinds on record, so there is nothing to ask the policy engine. Re-run the pipeline to take them."
                  : "The policy engine did not load in this process, so nothing was evaluated."}
              </p>
            </Card>
          )}
        </div>
      </div>
      {pdp.kind === "evaluated" ? (
        <div className="grid gap-4 md:grid-cols-2">
          <div
            data-testid="pdp-decision"
            data-decision={pdp.decision.decision}
            className={cn(
              "rounded-lg border px-4 py-3",
              pdp.decision.decision === "allow"
                ? "border-success-line bg-success-bg"
                : "border-err-line bg-err-bg",
            )}
          >
            <MonoLabel className="mb-1.5">Decision</MonoLabel>
            <StatusPill tone={pdp.decision.decision === "allow" ? "ok" : "err"}>
              {pdp.decision.decision}
            </StatusPill>
            <p className="mt-2 text-sm text-ink">
              {String(pdp.decision.reasons.length)} reason
              {pdp.decision.reasons.length === 1 ? "" : "s"}
              {pdp.decision.reasons.length > 0
                ? ` (${pdp.decision.reasons.join(", ")})`
                : ""} · {String(pdp.decision.errors.length)} error
              {pdp.decision.errors.length === 1 ? "" : "s"}
            </p>
          </div>
          <Alert
            tone={routingTone(pdp.routing)}
            title={open ? "Routing" : "Routing, if it ran now"}
            data-testid="pdp-routing"
            data-routing={pdp.routing.kind === "decided" ? pdp.routing.outcome : pdp.routing.reason}
          >
            {routingText(pdp.routing)}
          </Alert>
        </div>
      ) : null}
    </div>
  );
}

function ActionCard({
  title,
  body,
  testid,
  children,
}: {
  readonly title: string;
  readonly body: string;
  readonly testid: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <Card data-testid={testid} className="flex flex-col gap-3">
      <h3 className="font-display text-h3 font-bold text-ink-strong">{title}</h3>
      <p className="text-sm text-ink-muted">{body}</p>
      <div className="mt-auto">{children}</div>
    </Card>
  );
}

function AdminOnly({ label }: { readonly label: string }): JSX.Element {
  return (
    <Tooltip text="Admin only: an admin on the admissions reviewer list decides by hand.">
      {(described) => (
        <Button type="button" variant="secondary" size="sm" disabled {...described}>
          {label}
        </Button>
      )}
    </Tooltip>
  );
}

function ActionsTab({
  application,
  open,
  mayDecide,
}: {
  readonly application: AdmissionRow;
  readonly open: boolean;
  readonly mayDecide: boolean;
}): JSX.Element {
  const decided =
    application.decisionOutcome === null
      ? undefined
      : queueStatus({ ...application, liveSignals: 0 });
  const closed = (
    <p className="text-sm text-ink-soft">Only an application that is still waiting can change.</p>
  );
  return (
    <div className="flex flex-col gap-4">
      {decided === undefined ? null : (
        <Alert
          tone={STATUS_TONE[decided] === "err" ? "err" : "success"}
          data-testid="action-decided"
        >
          Decided: {STATUS_LABEL[decided]}, {instant(application.decidedAt)}.
        </Alert>
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <ActionCard
          testid="action-card-run"
          title="Re-run orchestrate"
          body="Runs the three collectors and the policy engine again. A reading that is still fresh is reused, not taken again. A decision is written only on an automatic approval or a sanctions match, and an automatic approval provisions the workspace in the same press, or finishes one that did not land."
        >
          {mayRunPipeline(application) ? (
            <RunOrchestrate applicationId={application.id} size="sm" />
          ) : (
            closed
          )}
        </ActionCard>
        <ActionCard
          testid="action-card-approve"
          title="Manual approve"
          body="Decides the application as approved, by one admin. It does not create the workspace: provisioning is a separate step. No second admin signs this yet."
        >
          {!open ? (
            closed
          ) : mayDecide ? (
            <ManualDecision applicationId={application.id} outcome="manual_approve" />
          ) : (
            <AdminOnly label="Approve" />
          )}
        </ActionCard>
        <ActionCard
          testid="action-card-decline"
          title="Manual decline"
          body="Decides the application as declined, by one admin. The refusal stays in the register: it cannot be deleted."
        >
          {!open ? (
            closed
          ) : mayDecide ? (
            <ManualDecision applicationId={application.id} outcome="manual_decline" />
          ) : (
            <AdminOnly label="Decline" />
          )}
        </ActionCard>
        <ActionCard
          testid="action-card-export"
          title="Export evidence"
          body="A signed record of the readings and the decision, for a regulator."
        >
          <Button type="button" variant="secondary" size="sm" disabled>
            Coming soon
          </Button>
        </ActionCard>
      </div>
    </div>
  );
}
