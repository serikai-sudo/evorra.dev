import { workspacePage } from "@/lib/workspace-request";
import { Card } from "@mcpshield/ui/components/card";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { AuditVerify } from "@/components/audit-verify";
import { Unavailable } from "@/components/unavailable";
import { getBackend } from "@/lib/backend";
import type { EventView } from "@/lib/activity";
import { formatCount } from "@/lib/format";
import { utcInstant } from "@/lib/policies";

export const metadata: Metadata = { title: "Activity" };

/** The chain is read per request; nothing here may be built ahead of one. */
export const dynamic = "force-dynamic";

/**
 * The audit chain, and the button that verifies it.
 *
 * Every row an agent's tool call and an operator's action leave is here, in the one order they
 * happened, under one verification. No fixture: the chain is a backend that exists, so with no
 * database the screen says so rather than inventing entries.
 */
async function ActivityPage({
  searchParams,
}: {
  readonly searchParams: Promise<{ readonly before?: string }>;
}): Promise<JSX.Element> {
  const before = beforeOf((await searchParams).before);
  const backend = getBackend();
  const [events, head, checkpoint] = await Promise.all([
    backend.events(before),
    backend.auditHead(),
    backend.checkpointHead(),
  ]);

  return (
    <>
      <ScreenHeader
        title="Activity and audit"
        subtitle="Every agent call and operator action, in the order they happened."
        mono="APPEND-ONLY · HASH-LINKED"
        actions={<AuditVerify />}
      />
      <div className="flex flex-col gap-8 px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <div className="grid gap-4 sm:grid-cols-3">
          <MetricTile
            label="Entries"
            value={
              head.source === "live" && head.data !== null
                ? formatCount(head.data.entries)
                : head.source === "live"
                  ? "0"
                  : "–"
            }
            hint="the chain's head sequence"
          />
          <MetricTile
            label="Last checkpoint"
            value={
              checkpoint.source === "live" && checkpoint.data !== null
                ? `#${String(checkpoint.data.sequenceNumber)}`
                : checkpoint.source === "live"
                  ? "none yet"
                  : "–"
            }
            hint={
              checkpoint.source === "live" && checkpoint.data !== null
                ? utcInstant(checkpoint.data.recordedAt)
                : "a signed anchor is written periodically"
            }
          />
          <MetricTile label="Verification" value="on demand" hint="press verify, read the result" />
        </div>

        {events.source !== "live" ? (
          <Unavailable
            title="The audit log is unavailable"
            reason={events.source === "unavailable" ? events.reason : "not_configured"}
          >
            It shows nothing rather than sample entries.
          </Unavailable>
        ) : (
          <EventsTable read={events.data} before={before} />
        )}
      </div>
    </>
  );
}

/** A `before` out of the query string, or nothing: a value that is not a sequence number is none. */
function beforeOf(value: string | undefined): number | undefined {
  if (value === undefined || !/^[1-9][0-9]{0,15}$/.test(value)) {
    return undefined;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

function EventsTable({
  read,
  before,
}: {
  readonly read: { readonly events: readonly EventView[]; readonly nextBefore?: number };
  readonly before: number | undefined;
}): JSX.Element {
  if (read.events.length === 0) {
    return (
      <Card>
        <h2 className="font-display text-h3 font-semibold text-ink-strong">
          {before === undefined ? "No entries yet" : "No older entries"}
        </h2>
        <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
          {before === undefined
            ? "The chain is empty. An entry appears here when an agent calls a tool or an operator signs in or approves a policy."
            : "This is the start of the chain."}
        </p>
      </Card>
    );
  }
  return (
    <Card className="overflow-hidden" padded={false}>
      <TableScroll label="Audit entries">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Audit entries, newest first</caption>
          <thead>
            <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
              <th scope="col" className="px-5 py-3 font-medium">
                Seq
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Event
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Who
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                What
              </th>
              <th scope="col" className="px-5 py-3 font-medium">
                Recorded
              </th>
            </tr>
          </thead>
          <tbody>
            {read.events.map((event) => (
              <EventRows key={event.sequenceNumber} event={event} />
            ))}
          </tbody>
        </table>
      </TableScroll>
      {read.nextBefore === undefined ? null : (
        <div className="border-t border-line px-5 py-3">
          <a
            href={`/activity?before=${String(read.nextBefore)}`}
            className={cn(
              "inline-flex min-h-8 items-center rounded text-sm font-medium text-accent hover:text-accent-strong",
              focusRing,
            )}
          >
            Older entries →
          </a>
        </div>
      )}
    </Card>
  );
}

function EventRows({ event }: { readonly event: EventView }): JSX.Element {
  return (
    <>
      <tr
        data-testid="event-row"
        className="border-b border-line-soft last:border-b-0 hover:bg-surface-2"
      >
        <td className="px-5 py-3 font-mono text-sm text-ink-muted">{event.sequenceNumber}</td>
        <td className="px-5 py-3">
          <StatusPill tone={event.tone}>{event.label}</StatusPill>
        </td>
        <td className="px-5 py-3 font-mono text-sm text-ink">{event.actor}</td>
        <td className="px-5 py-3 font-mono text-sm text-ink">{event.subject}</td>
        <td className="px-5 py-3 font-mono text-sm whitespace-nowrap text-ink-muted">
          {utcInstant(event.at)}
        </td>
      </tr>
      <tr className="border-b border-line-soft last:border-b-0">
        <td colSpan={5} className="px-5 pb-2">
          <details>
            <summary
              className={cn(
                "cursor-pointer rounded text-sm text-ink-soft hover:text-ink",
                focusRing,
              )}
            >
              payload
            </summary>
            <pre className="mt-2 overflow-x-auto rounded-lg bg-surface-2 px-3 py-2 font-mono text-sm text-ink">
              {event.payloadJson}
            </pre>
          </details>
        </td>
      </tr>
    </>
  );
}

export default workspacePage(ActivityPage);
