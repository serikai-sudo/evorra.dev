import type { ComponentPropsWithoutRef, ReactNode } from "react";

import { cn } from "../lib/utils";
import { Tooltip } from "./tooltip";

/**
 * The one pill geometry: a short word next to the thing it describes. `StatusPill` and
 * `RoleChip` are this component with a vocabulary, so every pill in the product has the same
 * height, radius and type size.
 */

export type BadgeTone = "neutral" | "accent" | "success" | "warn" | "err" | "info";

const TONE: Readonly<Record<BadgeTone, { readonly box: string; readonly dot: string }>> = {
  neutral: {
    box: "bg-surface-2 text-ink-muted ring-1 ring-line-strong ring-inset",
    dot: "bg-ink-soft",
  },
  accent: { box: "bg-accent-soft text-accent-strong", dot: "bg-accent" },
  success: { box: "bg-success-bg text-success-fg", dot: "bg-success-fg" },
  // The warn tint is nearly white, so the pill keeps a line around it.
  warn: { box: "bg-warn-bg text-warn-fg ring-1 ring-warn-line ring-inset", dot: "bg-warn-fg" },
  err: { box: "bg-err-bg text-err-fg", dot: "bg-err-fg" },
  info: { box: "bg-info-bg text-info-fg", dot: "bg-info-fg" },
};

export function Badge({
  tone = "neutral",
  dot = false,
  className,
  children,
  ...rest
}: ComponentPropsWithoutRef<"span"> & {
  readonly tone?: BadgeTone;
  /** A coloured dot before the word, for a state that is read at a glance. */
  readonly dot?: boolean;
}): ReactNode {
  const style = TONE[tone];
  return (
    <span
      className={cn(
        "inline-flex h-6 items-center gap-1.5 rounded-full px-2.5 text-sm font-semibold whitespace-nowrap",
        style.box,
        className,
      )}
      {...rest}
    >
      {dot ? <span aria-hidden="true" className={cn("size-1.5 rounded-full", style.dot)} /> : null}
      {children}
    </span>
  );
}

/**
 * Where a block of data comes from. `live` is read from a backend of this deployment; `demo` is
 * built into the application; `sample` is a prepared example the operator may replace;
 * `unavailable` means the backend exists and did not answer. A block that is not `live` says so
 * with this badge, so demo data can never pass for the real thing.
 */
export type DataSource = "live" | "demo" | "sample" | "unavailable";

export const SOURCE_LABEL: Readonly<Record<DataSource, string>> = {
  live: "Live",
  demo: "Demo data",
  sample: "Sample",
  unavailable: "Unavailable",
};

const SOURCE_TONE: Readonly<Record<DataSource, BadgeTone>> = {
  live: "success",
  demo: "warn",
  sample: "info",
  unavailable: "neutral",
};

export function SourceBadge({
  source,
  note,
  className,
}: {
  readonly source: DataSource;
  /** One sentence on why the data has this source, shown on hover and focus. */
  readonly note?: string;
  readonly className?: string;
}): ReactNode {
  const badge = (
    <Badge tone={SOURCE_TONE[source]} dot data-source={source} className={className}>
      {SOURCE_LABEL[source]}
    </Badge>
  );
  return note === undefined ? badge : <Tooltip text={note}>{badge}</Tooltip>;
}
