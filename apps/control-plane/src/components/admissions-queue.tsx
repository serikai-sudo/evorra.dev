import { Badge } from "@mcpshield/ui/components/badge";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { Input } from "@mcpshield/ui/components/field";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import Link from "next/link";
import type { JSX } from "react";

import { Unavailable } from "@/components/unavailable";
import type { Sourced } from "@/lib/backend";
import {
  ADMISSION_FILTERS,
  FILTER_LABEL,
  STATUS_LABEL,
  STATUS_TONE,
  admissionsHref,
  ageText,
  queueStatus,
  type AdmissionFilter,
  type AdmissionSummaryRow,
} from "@/lib/admissions-view";

/**
 * The left half of the screen: filter chips, a search, and the applications as links. A server
 * component: choosing an application is navigation, so it needs no client state and works without
 * JavaScript.
 */

const CHIP_TONE: Readonly<Record<AdmissionFilter, "neutral" | "warn" | "success">> = {
  all: "neutral",
  deferred: "warn",
  collecting: "neutral",
  approved: "success",
};

export function AdmissionsQueue({
  rows,
  filter,
  search,
  selected,
  now,
  limit,
}: {
  readonly rows: Sourced<readonly AdmissionSummaryRow[]>;
  readonly filter: AdmissionFilter;
  readonly search: string | undefined;
  readonly selected: string | undefined;
  readonly now: number;
  readonly limit: number;
}): JSX.Element {
  return (
    <aside
      aria-label="Applications"
      data-testid="admissions-queue"
      className="min-w-0 border-line lg:w-[620px] lg:shrink-0 lg:border-r"
    >
      <div className="flex flex-col gap-3 border-b border-line px-5 py-4 sm:px-8 lg:px-6">
        <nav aria-label="Filter applications" className="flex flex-wrap gap-2">
          {ADMISSION_FILTERS.map((which) => (
            <Link
              key={which}
              href={admissionsHref({ filter: which, q: search })}
              aria-current={which === filter ? "page" : undefined}
              data-testid={`admissions-filter-${which}`}
              className={cn("rounded-full", focusRing)}
            >
              <Badge
                tone={which === filter ? CHIP_TONE[which] : "neutral"}
                className={cn(which === filter ? "ring-2 ring-accent ring-inset" : "")}
              >
                {FILTER_LABEL[which]}
              </Badge>
            </Link>
          ))}
        </nav>
        <form method="get" action="/admissions" role="search" className="flex gap-2">
          {filter === "all" ? null : <input type="hidden" name="filter" value={filter} />}
          <label htmlFor="admissions-search" className="sr-only">
            Search applications
          </label>
          <Input
            id="admissions-search"
            name="q"
            type="search"
            defaultValue={search ?? ""}
            placeholder="Applicant, BIN or workspace"
            maxLength={64}
          />
          <button type="submit" className={buttonClassName({ variant: "secondary", size: "md" })}>
            Search
          </button>
        </form>
      </div>
      <QueueBody
        rows={rows}
        filter={filter}
        search={search}
        selected={selected}
        now={now}
        limit={limit}
      />
    </aside>
  );
}

function QueueBody({
  rows,
  filter,
  search,
  selected,
  now,
  limit,
}: {
  readonly rows: Sourced<readonly AdmissionSummaryRow[]>;
  readonly filter: AdmissionFilter;
  readonly search: string | undefined;
  readonly selected: string | undefined;
  readonly now: number;
  readonly limit: number;
}): JSX.Element {
  if (rows.source !== "live") {
    return (
      <div className="px-5 py-5 sm:px-8 lg:px-6">
        <Unavailable
          title="The application register is unavailable"
          reason={rows.source === "unavailable" ? rows.reason : "not_configured"}
        />
      </div>
    );
  }
  if (rows.data.length === 0) {
    return (
      <p
        data-testid="admissions-empty"
        className="px-5 py-6 text-body text-ink-muted sm:px-8 lg:px-6"
      >
        No applications match.
      </p>
    );
  }
  return (
    <>
      <TableScroll label="Applications">
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-line">
              {["Applicant", "BIN", "Outcome", "Age"].map((heading) => (
                <th
                  key={heading}
                  scope="col"
                  className="px-5 py-2.5 font-mono text-label text-ink-soft uppercase lg:px-6"
                >
                  {heading}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.data.map((row) => {
              const status = queueStatus(row);
              const current = row.id === selected;
              return (
                <tr
                  key={row.id}
                  data-testid="admission-row"
                  data-application-id={row.id}
                  className={cn(
                    "relative border-b border-line-soft hover:bg-surface-2",
                    current && "bg-surface-2 shadow-[inset_3px_0_0_var(--color-accent)]",
                  )}
                >
                  <td className="px-5 py-3 lg:px-6">
                    <Link
                      href={admissionsHref({ id: row.id, filter, q: search })}
                      aria-current={current ? "page" : undefined}
                      className={cn(
                        "block font-semibold text-ink-strong after:absolute after:inset-0",
                        focusRing,
                      )}
                    >
                      {row.orgLegalName}
                    </Link>
                    <span className="block font-mono text-sm break-all text-ink-muted">
                      {row.applicantSub}
                    </span>
                  </td>
                  <td className="px-5 py-3 font-mono text-sm whitespace-nowrap text-ink lg:px-6">
                    {row.orgIdentifierType === "kz_bin" ? row.orgIdentifierValue : "n/a"}
                  </td>
                  <td className="px-5 py-3 lg:px-6">
                    {status === undefined ? (
                      <StatusPill tone="err">Unreadable</StatusPill>
                    ) : (
                      <StatusPill tone={STATUS_TONE[status]}>{STATUS_LABEL[status]}</StatusPill>
                    )}
                  </td>
                  <td className="px-5 py-3 font-mono text-sm whitespace-nowrap text-ink-muted lg:px-6">
                    {ageText(row.createdAt, now)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableScroll>
      {rows.data.length >= limit ? (
        <p className="px-5 py-3 text-sm text-ink-soft sm:px-8 lg:px-6">
          Showing the first {String(limit)}. Narrow the list with a filter or a search.
        </p>
      ) : null}
    </>
  );
}
