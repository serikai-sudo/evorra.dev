import { Card } from "@mcpshield/ui/components/card";
import type { JSX } from "react";

/**
 * A tab of the version hub that has a route and no source yet.
 *
 * It says so in one sentence and then lists what the view will show, so an operator who lands
 * here learns where the information will live without being shown a number that nothing produced.
 * There is no sample, no placeholder figure and no "coming soon" graphic: the honest content of an
 * unbuilt view is its contract.
 */
export function PlannedView({
  name,
  shows,
}: {
  /** The tab's name as the bar shows it ("Cedar", "Four layers"). */
  readonly name: string;
  /** What the view will show once it is wired, one item per line. */
  readonly shows: readonly string[];
}): JSX.Element {
  return (
    <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <Card>
        <div data-testid="planned-view">
          <h2 className="font-display text-h3 font-bold text-ink-strong">
            This view is being built
          </h2>
          <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
            The {name} tab has a route and no source yet. Nothing on it is data. When it is wired,
            it will show:
          </p>
          <ul className="mt-3 max-w-[70ch] list-disc space-y-1 pl-5 text-body text-ink-muted">
            {shows.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </Card>
    </div>
  );
}
