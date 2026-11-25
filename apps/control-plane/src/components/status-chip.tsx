import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX, ReactNode } from "react";

export type ChipTone = "green" | "red" | "yellow";

const TONES: Readonly<Record<ChipTone, string>> = {
  green: "bg-swamp-200 text-swamp-700",
  red: "bg-brick-200 text-brick-500",
  yellow: "bg-ochre-200 text-ochre-500",
};

const DOT_TONES: Readonly<Record<ChipTone, string>> = {
  green: "bg-swamp-700",
  red: "bg-brick-500",
  yellow: "bg-ochre-500",
};

/**
 * The design's uppercase pill: policy status, rule effect, verdicts.
 * `compact` is the table variant; `pulse` adds the live dot.
 */
export function StatusChip({
  tone,
  compact = false,
  pulse = false,
  children,
}: {
  readonly tone: ChipTone;
  readonly compact?: boolean;
  readonly pulse?: boolean;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 rounded-full text-[11px] leading-[1.3] font-semibold uppercase",
        compact ? "px-2 py-0.5 tracking-[0.3px]" : "px-2.5 py-1 tracking-[0.4px]",
        pulse && "px-3 py-[5px]",
        TONES[tone],
      )}
    >
      {pulse ? (
        <span
          aria-hidden="true"
          className={cn("size-[7px] rounded-full motion-safe:animate-pulse", DOT_TONES[tone])}
        />
      ) : null}
      {children}
    </span>
  );
}
