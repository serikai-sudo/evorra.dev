import type { JSX } from "react";

import type { CategoryBar } from "@/lib/attack-theater-view";

/**
 * Score by category: six bars, two columns on a wide screen and one on a phone. Each bar is one
 * `role="img"` whose label says the whole thing in words; the number is printed beside the bar as
 * well, so the width is a second reading and never the only one. A category with nothing
 * exercised draws no fill and says so.
 */
export function CategoryBars({ bars }: { readonly bars: readonly CategoryBar[] }): JSX.Element {
  return (
    <div className="grid gap-x-10 gap-y-4 sm:grid-cols-2">
      {bars.map((bar) => (
        <div key={bar.category} role="img" aria-label={bar.aria} data-testid="category-bar">
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-body font-semibold text-ink-strong">{bar.label}</span>
            <span className="font-mono text-sm text-ink-muted tabular-nums">
              {bar.score === null ? "—" : String(bar.score)}
            </span>
          </div>
          <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-surface-2">
            {bar.score === null ? null : (
              <div
                className="h-2 rounded-full bg-accent"
                style={{ width: `${String(bar.score)}%` }}
              />
            )}
          </div>
          <div className="mt-1 text-sm text-ink-soft">
            {bar.score === null
              ? "not exercised"
              : `${String(bar.exercised)} of ${String(bar.total)} exercised`}
          </div>
        </div>
      ))}
    </div>
  );
}
