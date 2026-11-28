import type { ReactNode } from "react";

import { Card } from "./card";
import { cn } from "../lib/utils";

/**
 * One number with its name. The number is the whole point, so it gets the display face and the
 * label stays small above it.
 */
export function MetricTile({
  label,
  value,
  hint,
  tone = "ink",
  className,
}: {
  readonly label: string;
  readonly value: string;
  /** One short line under the number, for a unit or a time. */
  readonly hint?: string;
  readonly tone?: "ink" | "accent" | "ok" | "err";
  readonly className?: string;
}): ReactNode {
  return (
    <Card className={cn("px-5 py-4", className)} padded={false}>
      <div className="text-[11.5px] font-medium tracking-[0.02em] text-ink-soft uppercase">
        {label}
      </div>
      <div
        className={cn(
          "mt-2 font-display text-[26px] leading-none font-bold tabular-nums",
          tone === "ink" && "text-ink-strong",
          tone === "accent" && "text-accent",
          tone === "ok" && "text-ok-fg",
          tone === "err" && "text-err-fg",
        )}
      >
        {value}
      </div>
      {hint === undefined ? null : (
        <div className="mt-1.5 font-mono text-[11.5px] text-ink-dim">{hint}</div>
      )}
    </Card>
  );
}
