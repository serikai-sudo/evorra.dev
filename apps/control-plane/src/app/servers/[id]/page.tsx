import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { ACTIVITY_GRID, ActivityRow } from "@/components/activity-row";
import { AuditVerify } from "@/components/audit-verify";
import { LiveFeed } from "@/components/live-feed";
import { MetricTile } from "@/components/metric-tile";
import { PageFooter } from "@/components/page-footer";
import { RichText } from "@/components/rich-text";
import { CardLabel, SectionHeading } from "@/components/section-heading";
import { StatusChip } from "@/components/status-chip";
import { Breadcrumb, TopBar } from "@/components/top-bar";
import { getBackend, showsDemoData, type LiveAuditHead, type Sourced } from "@/lib/backend";
import { AUDIT_DEMO_FACTS } from "@/lib/fixtures";
import { formatCount } from "@/lib/format";

export const metadata: Metadata = { title: "Live server" };

// Read on every request; the live feed re-renders this page every 2 s.
export const dynamic = "force-dynamic";

const TABS = [
  "Overview",
  "What's exposed",
  "Who's using it right now",
  "Audit log",
  "Technical details",
] as const;
const ACTIVE_TAB: (typeof TABS)[number] = "Who's using it right now";

const OUTLINE_BUTTON =
  "rounded-full border border-beige-line px-[18px] py-2.5 text-[13px] text-ink-900";

function AuditCard({ audit }: { readonly audit: Sourced<LiveAuditHead> }): JSX.Element {
  const demo = audit.source === "fixture";
  return (
    <div
      data-testid="audit-card"
      data-source={audit.source}
      className="rounded-2xl border border-beige-line bg-beige-surface px-[22px] py-5"
    >
      <CardLabel className="mb-1.5">Audit log</CardLabel>
      <p className="mb-3.5 text-xs leading-[1.5] text-ink-400">
        Every decision we make is written to a chain nobody can edit — not even your admin.
        Here&apos;s the latest entry.
      </p>
      {audit.source === "unavailable" ? (
        <p className="mb-3.5 text-xs font-medium text-brick-500">Unavailable</p>
      ) : audit.data === null ? (
        <p className="mb-3.5 text-xs text-ink-600">No entries yet</p>
      ) : (
        <>
          <div className="mb-1 text-[11px] text-ink-600">Entries recorded</div>
          <div className="mb-3.5 font-serif text-[28px] leading-none text-ink-900">
            {formatCount(audit.data.entries)}
          </div>
          <div className="mb-1 text-[11px] text-ink-600">Last entry fingerprint</div>
          <div className="mb-3.5 rounded-lg bg-beige-bg px-2.5 py-2 font-mono text-[11px] break-all text-ink-900">
            {audit.data.fingerprint}
          </div>
        </>
      )}
      {/* The v1 chain has no signing key yet: the signer is demo data only. */}
      {demo ? (
        <>
          <div className="mb-1 text-[11px] text-ink-600">Signed by</div>
          <div className="mb-3.5 text-xs text-ink-900">
            {AUDIT_DEMO_FACTS.signedBy}{" "}
            <span className="text-ink-400">({AUDIT_DEMO_FACTS.signedByHost})</span>
          </div>
        </>
      ) : null}
      <AuditVerify demoLastChecked={demo ? AUDIT_DEMO_FACTS.lastChecked : undefined} />
    </div>
  );
}

export default async function ServerPage({
  params,
}: {
  readonly params: Promise<{ id: string }>;
}): Promise<JSX.Element> {
  const backend = getBackend();
  const loaded = backend.server((await params).id);
  if (loaded === undefined) {
    notFound();
  }
  const server = loaded.data;
  const audit = await backend.auditHead();
  const { metrics } = server;

  return (
    <>
      <TopBar active="servers" />
      <main className="flex-1">
        <Breadcrumb
          parent="Live servers"
          href="/servers/credit-dossier"
          current={server.policyTitle}
        />

        <div className="flex flex-wrap items-end justify-between gap-12 px-12 pt-4 pb-6">
          <div>
            <div className="flex flex-wrap items-center gap-3.5">
              <h1 className="font-serif text-[48px] leading-none font-normal tracking-[-1px] text-ink-900">
                {server.name}
              </h1>
              <StatusChip tone="green" pulse>
                Live · {server.runningFor}
              </StatusChip>
            </div>
            <p className="mt-3 text-[13px] text-ink-600">
              Serving your rule <b className="font-medium text-ink-900">{server.policyTitle}</b>,
              deployed {server.deployedAt}. {server.exposure}
            </p>
          </div>
          {/* No server runtime in v1 (step `pep`): these controls are not wired yet. */}
          <div className="flex gap-2.5">
            <button type="button" aria-disabled="true" className={OUTLINE_BUTTON}>
              Pause server
            </button>
            <button
              type="button"
              aria-disabled="true"
              className="rounded-full bg-ink-900 px-[18px] py-2.5 text-[13px] text-beige-bg"
            >
              Rotate signing key
            </button>
          </div>
        </div>

        <nav
          aria-label="Server sections"
          className="flex flex-wrap gap-7 border-b border-beige-line px-12"
        >
          {TABS.map((tab) => (
            <span
              key={tab}
              aria-current={tab === ACTIVE_TAB ? "page" : undefined}
              className={cn(
                "border-b-2 pt-2.5 pb-3.5 text-[13px]",
                tab === ACTIVE_TAB
                  ? "border-swamp-500 font-medium text-ink-900"
                  : "border-transparent text-ink-600",
              )}
            >
              {tab}
            </span>
          ))}
        </nav>

        <div className="flex flex-wrap items-start gap-7 px-12 pt-7 pb-12">
          <div className="flex min-w-0 flex-[1_1_820px] flex-col gap-5">
            <div className="grid grid-cols-4 gap-3">
              <MetricTile
                label="Requests per minute"
                value={formatCount(metrics.requestsPerMinute)}
                note={metrics.trend}
                noteTone="green"
              />
              <MetricTile
                label="Allowed"
                value={`${String(metrics.allowedPercent)}%`}
                valueTone="green"
                note={`${formatCount(metrics.allowed)} of ${formatCount(metrics.total)} requests`}
              />
              <MetricTile
                label="Blocked"
                value={`${String(metrics.blockedPercent)}%`}
                valueTone="red"
                note={`${formatCount(metrics.blocked)} — all by your rules`}
              />
              <MetricTile
                label="Typical response"
                value={String(metrics.typicalMs)}
                unit="ms"
                note="Decision + receipt written"
              />
            </div>

            <section>
              <SectionHeading
                title="Who's using it right now"
                size={26}
                description="New requests appear at the top. Blocked ones are highlighted in soft red."
                aside={<LiveFeed />}
              />
              <div
                role="table"
                aria-label="Who's using it right now"
                className="overflow-hidden rounded-2xl border border-beige-line bg-beige-surface"
              >
                <div
                  role="row"
                  className={cn(ACTIVITY_GRID, "border-b border-beige-divider bg-beige-bg py-3.5")}
                >
                  {["When", "Who", "What they did", "Our answer", "Took"].map((header) => (
                    <span
                      key={header}
                      role="columnheader"
                      className="text-[11px] font-semibold tracking-[0.3px] text-ink-600 uppercase"
                    >
                      {header}
                    </span>
                  ))}
                </div>
                {server.activity.map((entry, index) => (
                  <ActivityRow
                    key={entry.time}
                    entry={entry}
                    last={index === server.activity.length - 1}
                  />
                ))}
              </div>
            </section>
          </div>

          <aside className="flex flex-[0_0_340px] flex-col gap-4">
            <AuditCard audit={audit} />
            <div className="rounded-2xl border border-beige-line bg-beige-surface px-[22px] py-5">
              <CardLabel className="mb-2.5">Why we blocked these</CardLabel>
              <p className="mb-3 text-xs leading-[1.5] text-ink-400">
                We never tell the bot <i>why</i> it was blocked (that would help it find loopholes).
                Your team sees the reason here.
              </p>
              <div className="flex flex-col gap-3">
                {server.blockReasons.map((reason) => (
                  <div key={reason.entry} className="rounded-lg bg-brick-50 px-3 py-2.5">
                    <div className="mb-[3px] text-[11px] text-ink-600">
                      Entry {formatCount(reason.entry)}
                    </div>
                    <div className="text-xs text-brick-500">
                      <RichText value={reason.text} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </aside>
        </div>
      </main>
      <PageFooter demo={showsDemoData(loaded, audit)} />
    </>
  );
}
