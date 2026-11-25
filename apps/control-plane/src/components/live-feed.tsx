"use client";

import { cn } from "@mcpshield/ui/lib/utils";
import { useRouter } from "next/navigation";
import { useEffect, useState, type JSX } from "react";

const REFRESH_MS = 2_000;

/**
 * "● Live" + "Pause the feed". While live, the server page is re-rendered every 2 s with
 * `router.refresh()`: data stays on the server (no JSON endpoint, no client fetch). A hidden
 * tab does not refresh.
 */
export function LiveFeed(): JSX.Element {
  const router = useRouter();
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) {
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
  }, [paused, router]);

  return (
    <div className="flex items-center gap-3">
      <span
        className={cn(
          "inline-flex items-center gap-1.5 text-xs",
          paused ? "text-ink-600" : "text-swamp-500",
        )}
      >
        <span
          aria-hidden="true"
          className={cn(
            "size-1.5 rounded-full",
            paused ? "bg-ink-400" : "bg-swamp-500 motion-safe:animate-pulse",
          )}
        />
        {paused ? "Paused" : "Live"}
      </span>
      <button
        type="button"
        aria-pressed={paused}
        onClick={() => {
          setPaused((value) => !value);
        }}
        className="cursor-pointer rounded-full border border-beige-line px-3 py-1.5 text-xs text-ink-900"
      >
        {paused ? "Resume the feed" : "Pause the feed"}
      </button>
    </div>
  );
}
