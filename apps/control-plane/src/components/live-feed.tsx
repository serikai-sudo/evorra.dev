"use client";

import { Button } from "@mcpshield/ui/components/button";
import { cn } from "@mcpshield/ui/lib/utils";
import { useRouter } from "next/navigation";
import { startTransition, useEffect, useState, type JSX } from "react";

/**
 * "Live" plus a pause. While live, the server page is re-rendered every 2 s with
 * `router.refresh()`: the data stays on the server, so there is no JSON endpoint and no client
 * fetch. A hidden tab does not refresh.
 *
 * The refresh runs inside `startTransition`, so the rows already on the screen stay put while the
 * new ones render, which is the whole point of a feed that updates under the reader. The
 * standalone function and not `useTransition`: the Live dot is driven by the pause, not by
 * whether a refresh happens to be in flight.
 */

const REFRESH_MS = 2_000;

export function LiveFeed(): JSX.Element {
  const router = useRouter();
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) {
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
  }, [paused, router]);

  return (
    <span className="inline-flex items-center gap-2.5">
      <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-ink-muted">
        <span
          aria-hidden="true"
          className={cn(
            "size-1.5 rounded-full",
            paused ? "bg-ink-dim" : "bg-accent motion-safe:animate-pulse",
          )}
        />
        {paused ? "Paused" : "Live"}
      </span>
      <Button
        variant="secondary"
        size="sm"
        aria-pressed={paused}
        onClick={() => {
          setPaused((previous) => !previous);
        }}
      >
        {paused ? "Resume the feed" : "Pause the feed"}
      </Button>
    </span>
  );
}
