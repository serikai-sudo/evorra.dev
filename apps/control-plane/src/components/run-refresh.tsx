"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/**
 * While a run is in flight, re-renders the server page every few seconds with `router.refresh()`,
 * so a viewer who did not press the button — or who pressed it in another tab — sees the results
 * land without reloading. The data stays on the server: no JSON endpoint and no client fetch. A
 * hidden tab does not refresh, and a page that is not running renders nothing and schedules
 * nothing.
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
        router.refresh();
      }
    }, REFRESH_MS);
    return () => {
      clearInterval(timer);
    };
  }, [running, router]);

  return null;
}
