import type { JSX } from "react";

import { HealthIndicator } from "./health-indicator";

/**
 * Bottom of every screen: whether the page shows demo data (a loader answered from fixtures)
 * and the API health check.
 */
export function PageFooter({ demo }: { readonly demo: boolean }): JSX.Element {
  return (
    <footer className="flex flex-wrap items-center justify-between gap-4 border-t border-beige-line px-12 py-5 text-xs text-ink-600">
      {demo ? (
        <p data-testid="demo-notice">
          <b className="font-semibold text-ink-900">Demo data</b> · sample names and numbers, not
          your bank&apos;s live activity.
        </p>
      ) : (
        <span />
      )}
      <HealthIndicator />
    </footer>
  );
}
