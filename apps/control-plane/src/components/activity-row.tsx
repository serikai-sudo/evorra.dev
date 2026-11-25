import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX } from "react";

import type { ActivityEntry } from "@/lib/fixtures";

import { StatusChip } from "./status-chip";

/** Shared column grid of the live activity table (header and rows). */
export const ACTIVITY_GRID = "grid grid-cols-[76px_1fr_180px_100px_60px] items-center gap-3 px-5";

/** One decision in the live feed; blocked ones are highlighted in soft red. */
export function ActivityRow({
  entry,
  last,
}: {
  readonly entry: ActivityEntry;
  readonly last: boolean;
}): JSX.Element {
  const blocked = entry.decision === "blocked";
  return (
    <div
      role="row"
      data-decision={entry.decision}
      className={cn(
        ACTIVITY_GRID,
        "py-3 text-xs text-ink-900",
        !last && "border-b border-beige-divider",
        blocked && "bg-brick-50",
      )}
    >
      <span role="cell" className="font-mono text-ink-600">
        {entry.time}
      </span>
      <span role="cell">
        {entry.agent} · on behalf of <b className="font-medium">{entry.onBehalfOf}</b>
        {entry.note === undefined ? null : <span className="text-brick-500"> ({entry.note})</span>}
      </span>
      <span role="cell">{entry.action}</span>
      <span role="cell">
        <StatusChip tone={blocked ? "red" : "green"} compact>
          {blocked ? "Blocked" : "Allowed"}
        </StatusChip>
      </span>
      <span role="cell" className="font-mono text-ink-600">
        {entry.tookMs} ms
      </span>
    </div>
  );
}
