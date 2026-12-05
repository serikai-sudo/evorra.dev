import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { JSX } from "react";

import { arcDash, type TheaterView } from "@/lib/attack-theater-view";

/**
 * The benchmark's grade as a radial gauge: a ring lit to `overall` percent, the letter in the
 * middle, the number under it and the verdict beside it.
 *
 * Inline SVG with the design tokens as classes (`stroke-line-strong`, `stroke-accent`), no chart
 * library. The ring is one `role="img"` with the grade and the score in its label; everything the
 * ring says is also printed as text next to it, so nothing here is carried by hue alone.
 */

const RADIUS = 52;
const CENTRE = 60;

export function BenchmarkGauge({ view }: { readonly view: TheaterView }): JSX.Element {
  const label = `Benchmark grade ${view.grade}, ${String(view.overall)} of 100`;
  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:gap-6">
      <div className="relative size-[120px] shrink-0" role="img" aria-label={label}>
        <svg viewBox="0 0 120 120" className="size-full" aria-hidden="true" focusable="false">
          <circle
            cx={CENTRE}
            cy={CENTRE}
            r={RADIUS}
            fill="none"
            strokeWidth={10}
            className="stroke-line-strong"
          />
          <circle
            cx={CENTRE}
            cy={CENTRE}
            r={RADIUS}
            fill="none"
            strokeWidth={10}
            strokeLinecap="round"
            strokeDasharray={arcDash(view.overall, RADIUS)}
            transform={`rotate(-90 ${String(CENTRE)} ${String(CENTRE)})`}
            className={view.passed ? "stroke-accent" : "stroke-err-fg"}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-display text-display leading-none font-bold text-accent-strong">
            {view.grade}
          </span>
          <span className="mt-1 font-mono text-sm text-ink-muted tabular-nums">
            {view.overall} / 100
          </span>
        </div>
      </div>
      <div className="min-w-0">
        <div className="text-label font-medium text-ink-soft uppercase">Benchmark grade</div>
        <div className="mt-1.5 font-display text-h2 font-bold text-ink-strong tabular-nums">
          {view.overall} / 100
        </div>
        <div className="mt-2.5">
          <StatusPill tone={view.verdict.tone}>{view.verdict.text}</StatusPill>
        </div>
        {view.hardFails.length === 0 ? null : (
          <ul className="mt-2.5 list-disc space-y-1 pl-5 text-sm text-err-fg">
            {view.hardFails.map((sentence) => (
              <li key={sentence}>{sentence}</li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
