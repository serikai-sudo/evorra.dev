"use client";

import { useRouter } from "next/navigation";
import { startTransition, useEffect } from "react";

/**
 * While a run is in flight, re-renders the server page every few seconds with `router.refresh()`,
 * so a viewer who did not press the button — or who pressed it in another tab — sees the results
 * land without reloading. The data stays on the server: no JSON endpoint and no client fetch. A
 * hidden tab does not refresh, and a page that is not running renders nothing and schedules
 * nothing.
 *
 * The refresh runs inside `startTransition`, so React keeps what is on the screen until the new
 * server UI is ready instead of suspending the tree it is replacing. The standalone function and
 * not `useTransition`: this component has no pending state of its own to show.
 */

const REFRESH_MS = 3_000;

export function RunRefresh({ running }: { readonly running: boolean }): null {
  const router = useRouter();

  useEffect(() => {
    if (!running) {
      return undefined;
    }
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") {
        startTransition(() => {
          router.refresh();
        });
      }
    }, REFRESH_MS);
    return () => {
      clearInterval(timer);
    };
  }, [running, router]);

  return null;
}
