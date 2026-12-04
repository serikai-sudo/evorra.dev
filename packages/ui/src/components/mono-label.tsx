import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * A section label in the mono face: the `label` step of the scale, spaced, upper case. For the
 * name of a block, never for data: data uses `sm` or larger.
 */
export function MonoLabel({
  children,
  className,
  tone = "page",
}: {
  readonly children: ReactNode;
  readonly className?: string;
  /** `cosmos` when the label sits on a dark panel. */
  readonly tone?: "page" | "cosmos";
}): ReactNode {
  return (
    <div
      className={cn(
        "font-mono text-label uppercase",
        tone === "page" ? "text-ink-soft" : "text-cosmos-text-muted",
        className,
      )}
    >
      {children}
    </div>
  );
}
