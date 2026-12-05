import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

/**
 * The order of one `tools/call` through the generated server, as a row of six stages.
 *
 * This is the server-factory's actual order — admission, the identity resolver, the closed
 * argument schema, the Cedar PDP, the audit record, and only then the upstream — not an
 * illustration of one. The arrows are decorative SVG and hidden from assistive technology; the
 * stages are real text in an ordered list, so the figure reads as a sequence without them.
 */

type Stage = {
  readonly name: string;
  readonly detail: string;
  /** The PDP is the stage the policy lives in; it is drawn in the accent. */
  readonly accent?: boolean;
};

const STAGES: readonly Stage[] = [
  { name: "Admission", detail: "bounded" },
  { name: "Resolver", detail: "identity" },
  { name: "Schema & args", detail: "closed record" },
  { name: "PDP (Cedar)", detail: "deny by default", accent: true },
  { name: "Audit", detail: "hash chain" },
  { name: "Upstream", detail: "the tool itself" },
];

function Arrow(): JSX.Element {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      viewBox="0 0 16 16"
      className="absolute top-1/2 -right-4 hidden size-4 -translate-y-1/2 stroke-ink-dim lg:block"
      fill="none"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M2 8h11M9 4l4 4-4 4" />
    </svg>
  );
}

export function DefensePipeline(): JSX.Element {
  return (
    <figure>
      <ol className="grid grid-cols-2 gap-x-8 gap-y-3 sm:grid-cols-3 lg:grid-cols-6">
        {STAGES.map((stage, index) => (
          <li
            key={stage.name}
            className={cn(
              "relative rounded-lg border px-3 py-2.5",
              stage.accent === true
                ? "border-accent bg-accent-soft text-accent-strong"
                : "border-line bg-surface text-ink-strong",
            )}
          >
            <div className="text-sm font-semibold">{stage.name}</div>
            <div
              className={cn(
                "mt-0.5 text-sm",
                stage.accent === true ? "text-accent-strong" : "text-ink-muted",
              )}
            >
              {stage.detail}
            </div>
            {index < STAGES.length - 1 ? <Arrow /> : null}
          </li>
        ))}
      </ol>
      <figcaption className="mt-3 max-w-[80ch] text-sm text-ink-muted">
        One <span className="font-mono">tools/call</span> passes these stages in this order, and the
        upstream runs only after an explicit allow and an accepted audit record. Most attacks in the
        corpus are rejected before the PDP is asked: a bad argument, an unknown tool or a forged
        principal never reaches Cedar.
      </figcaption>
    </figure>
  );
}
