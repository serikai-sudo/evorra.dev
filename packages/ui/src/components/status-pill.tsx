import type { ReactNode } from "react";

import { cn } from "../lib/utils";

export type StatusTone = "ok" | "warn" | "err" | "info" | "accent" | "neutral";

const TONES: Readonly<Record<StatusTone, { readonly box: string; readonly dot: string }>> = {
  ok: { box: "bg-ok-bg text-ok-fg", dot: "bg-ok-dot" },
  warn: { box: "bg-warn-bg text-warn-fg", dot: "bg-warn-fg" },
  err: { box: "bg-err-bg text-err-fg", dot: "bg-err-fg" },
  info: { box: "bg-info-bg text-info-fg", dot: "bg-info-fg" },
  accent: { box: "bg-accent-soft text-accent-strong", dot: "bg-accent" },
  neutral: { box: "bg-beige-bg text-ink-muted", dot: "bg-ink-soft" },
};

/** A short state next to the thing it describes. The dot carries the color at a glance. */
export function StatusPill({
  children,
  tone,
  dot = true,
  className,
}: {
  readonly children: ReactNode;
  readonly tone: StatusTone;
  readonly dot?: boolean;
  readonly className?: string;
}): ReactNode {
  const style = TONES[tone];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full px-[11px] py-[5px]",
        "text-[12px] font-semibold",
        style.box,
        className,
      )}
    >
      {dot ? <span className={cn("size-1.5 rounded-full", style.dot)} /> : null}
      {children}
    </span>
  );
}
