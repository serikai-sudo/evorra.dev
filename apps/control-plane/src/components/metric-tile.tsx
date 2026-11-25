import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

/** One of the four numbers at the top of a live server. */
export function MetricTile({
  label,
  value,
  unit,
  valueTone = "neutral",
  note,
  noteTone = "neutral",
}: {
  readonly label: string;
  readonly value: string;
  readonly unit?: string;
  readonly valueTone?: "neutral" | "green" | "red";
  readonly note: string;
  readonly noteTone?: "neutral" | "green";
}): JSX.Element {
  return (
    <div className="rounded-2xl border border-beige-line bg-beige-surface px-5 py-[18px]">
      <div className="mb-2 text-[11px] font-semibold tracking-[0.4px] text-ink-600 uppercase">
        {label}
      </div>
      <div
        className={cn(
          "font-serif text-[36px] leading-none",
          valueTone === "neutral" && "text-ink-900",
          valueTone === "green" && "text-swamp-500",
          valueTone === "red" && "text-brick-500",
        )}
      >
        {value}
        {unit === undefined ? null : <span className="text-lg text-ink-600"> {unit}</span>}
      </div>
      <div
        className={cn("mt-1 text-[11px]", noteTone === "green" ? "text-swamp-500" : "text-ink-600")}
      >
        {note}
      </div>
    </div>
  );
}
