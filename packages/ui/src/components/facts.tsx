import type { ReactNode } from "react";

import { cn } from "../lib/utils";
import { CopyButton } from "./copy-button";

/**
 * Labelled values: a digest, an address, a count. Two layouts of the same `dl`: `inline` lays the
 * pairs out in a wrapping row; `rows` stacks them with a label column, for a register entry a
 * regulator reads top to bottom.
 */
export type FactsLayout = "inline" | "rows";

export function Facts({
  layout = "inline",
  className,
  children,
}: {
  readonly layout?: FactsLayout;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  return (
    <dl
      data-layout={layout}
      className={cn(
        layout === "inline" ? "flex flex-wrap gap-x-8 gap-y-3" : "divide-y divide-line-soft",
        className,
      )}
    >
      {children}
    </dl>
  );
}

export function Fact({
  label,
  mono = false,
  copy,
  row = false,
  className,
  children,
}: {
  readonly label: string;
  /** The value is something an operator copies: mono face, breaks anywhere. */
  readonly mono?: boolean;
  /** The exact text a copy button puts on the clipboard, when the value is worth copying. */
  readonly copy?: string;
  /** Inside `Facts layout="rows"`. */
  readonly row?: boolean;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  return (
    <div
      className={cn(
        "min-w-0",
        row && "py-3 sm:grid sm:grid-cols-[220px_minmax(0,1fr)] sm:items-baseline sm:gap-4",
        className,
      )}
    >
      <dt
        className={
          row ? "text-sm text-ink-muted" : "text-label font-medium text-ink-soft uppercase"
        }
      >
        {label}
      </dt>
      <dd
        className={cn(
          "flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-sm text-ink-strong",
          row ? "mt-1 sm:mt-0" : "mt-1",
          mono && "font-mono break-all",
        )}
      >
        <span className="min-w-0">{children}</span>
        {copy === undefined ? null : <CopyButton value={copy} />}
      </dd>
    </div>
  );
}
