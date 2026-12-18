import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";
import { COSMOS } from "@/components/sign-in-panel";
import {
  PANEL_COPY,
  progressSteps,
  STEP_STATUS_LABEL,
  type StatusView,
  type StepStatus,
} from "@/lib/apply-status-view";

/**
 * The left half of `/apply/status/<token>`: how far this one application has come, in the order
 * the pipeline runs it. Server-rendered from the status alone.
 *
 * Not a heading, like the `/apply` panel: the page's one `h1` is the status itself. The steps are
 * an ordered list, and each says its own state in words, because the circle that shows it is
 * decoration. A page that opened no application draws no steps.
 */

const CIRCLE: Readonly<Record<StepStatus, string>> = {
  done: "bg-cosmos-ok text-cosmos-bg",
  current: "bg-accent text-accent-fg",
  refused: "bg-cosmos-err text-cosmos-bg",
  pending: "border border-cosmos-line text-cosmos-text-muted",
};

function Glyph({ status, index }: Readonly<{ status: StepStatus; index: number }>): JSX.Element {
  if (status === "done") {
    return (
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M5 13l4 4L19 7"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  if (status === "refused") {
    return (
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M7 7l10 10M17 7L7 17"
          stroke="currentColor"
          strokeWidth="3"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  return <span aria-hidden="true">{index + 1}</span>;
}

export function ApplyStatusPanel({ view }: Readonly<{ view: StatusView }>): JSX.Element {
  const steps = progressSteps(view);
  const last = steps.length - 1;
  return (
    <aside
      aria-label="About this status"
      style={{ backgroundImage: COSMOS }}
      className="flex flex-col justify-between gap-10 bg-cosmos-bg bg-cover bg-center px-5 py-5 text-cosmos-text sm:px-8 lg:min-h-screen lg:p-10"
    >
      <div className="flex flex-col gap-10">
        <div className="flex items-center gap-2.5 text-cosmos-star">
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-cosmos-text">evorra</span>
        </div>
        <div className="hidden flex-col gap-4 lg:flex">
          <MonoLabel tone="cosmos">{PANEL_COPY.label}</MonoLabel>
          <p className="font-display text-display font-bold">{PANEL_COPY.title}</p>
          <p className="max-w-[46ch] text-body-lg text-cosmos-text-muted">{PANEL_COPY.lead}</p>
        </div>
        {steps.length === 0 ? null : (
          <div className="hidden flex-col gap-5 lg:flex">
            <MonoLabel tone="cosmos">{PANEL_COPY.progress}</MonoLabel>
            <ol className="flex flex-col" data-testid="status-steps">
              {steps.map((step, index) => (
                <li
                  key={step.title}
                  data-status={step.status}
                  className="relative flex gap-3.5 pb-6 last:pb-0"
                >
                  {index === last ? null : (
                    <span
                      aria-hidden="true"
                      className={
                        step.status === "done"
                          ? "absolute top-7 bottom-0 left-[11px] w-0.5 bg-cosmos-ok"
                          : "absolute top-7 bottom-0 left-[11px] w-px bg-cosmos-line"
                      }
                    />
                  )}
                  <span
                    className={`relative flex size-6 shrink-0 items-center justify-center rounded-full font-mono text-sm font-bold ${CIRCLE[step.status]}`}
                  >
                    <Glyph status={step.status} index={index} />
                  </span>
                  <div className="flex flex-col gap-1">
                    <p className="text-body font-semibold text-cosmos-text">
                      {step.title}
                      <span className="sr-only">, {STEP_STATUS_LABEL[step.status]}</span>
                    </p>
                    <p className="max-w-[48ch] text-sm text-cosmos-text-muted">{step.body}</p>
                  </div>
                </li>
              ))}
            </ol>
          </div>
        )}
      </div>
      <p className="hidden max-w-[52ch] text-sm text-cosmos-text-muted lg:block">
        {PANEL_COPY.footnote}
      </p>
    </aside>
  );
}
