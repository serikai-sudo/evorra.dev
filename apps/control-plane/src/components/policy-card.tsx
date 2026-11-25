import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

import type { PolicyIcon, PolicySummary } from "@/lib/fixtures";
import { formatCount } from "@/lib/format";

import { IconChip } from "./icon-chip";
import { IconAlertCircle, IconCheckCircle, IconDiamonds, IconWarning } from "./icons";
import { StatusChip, type ChipTone } from "./status-chip";

const ICONS: Readonly<Record<PolicyIcon, () => JSX.Element>> = {
  diamonds: () => <IconDiamonds />,
  "check-circle": () => <IconCheckCircle />,
  "alert-circle": () => <IconAlertCircle />,
  warning: () => <IconWarning />,
};

function things(count: number, what: string): JSX.Element {
  return (
    <span>
      <b className="font-semibold text-ink-900">{count}</b>{" "}
      <span className="text-ink-600">
        {count === 1 ? "thing" : "things"} {what}
      </span>
    </span>
  );
}

function tests(passed: number, total: number): JSX.Element {
  return (
    <span>
      <b className={cn("font-semibold", passed === total ? "text-swamp-500" : "text-brick-500")}>
        {passed} / {total}
      </b>{" "}
      <span className="text-ink-600">security tests passed</span>
    </span>
  );
}

/** A policy in the list; the status decides the colour, chip and the facts shown. */
export function PolicyCard({ policy }: { readonly policy: PolicySummary }): JSX.Element {
  const { state } = policy;
  const tone: ChipTone =
    state.status === "in_production" ? "green" : state.status === "needs_answer" ? "yellow" : "red";
  const chip =
    state.status === "in_production"
      ? "In production"
      : state.status === "needs_answer"
        ? `Needs your answer · ${String(state.openQuestions)}`
        : "Can't deploy yet";
  const Icon = ICONS[policy.icon];

  return (
    <article
      data-testid="policy-card"
      data-status={state.status}
      className={cn(
        "flex gap-6 rounded-[20px] border bg-beige-surface px-8 py-7",
        state.status === "blocked" ? "border-brick-200" : "border-beige-line",
      )}
    >
      <IconChip tone={tone}>
        <Icon />
      </IconChip>
      <div className="min-w-0 flex-1">
        <div className="mb-1.5 flex flex-wrap items-center gap-3">
          <h3 className="font-serif text-[26px] leading-[1.1] font-normal tracking-[-0.3px] text-ink-900">
            {policy.title}
          </h3>
          <StatusChip tone={tone}>{chip}</StatusChip>
        </div>
        <p className="mb-5 text-sm leading-[1.55] text-ink-600">{policy.summary}</p>
        <div className="flex flex-wrap items-baseline gap-7 text-[13px]">
          {state.status === "needs_answer" ? (
            <span className="text-ochre-500">
              {state.openQuestions} questions open · answer them to continue
            </span>
          ) : (
            <>
              {things(state.allowed, "allowed")}
              {things(state.blocked, "blocked")}
              {tests(state.testsPassed, state.testsTotal)}
              {state.status === "in_production" ? (
                <span>
                  <b className="font-semibold text-ink-900">{formatCount(state.decisions)}</b>{" "}
                  <span className="text-ink-600">decisions recorded</span>
                </span>
              ) : (
                <span className="text-ink-600">Not deployed</span>
              )}
            </>
          )}
          <span className="ml-auto text-ink-600">{policy.updated}</span>
        </div>
      </div>
    </article>
  );
}
