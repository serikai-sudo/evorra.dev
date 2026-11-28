import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/** A section label in the mono face: small, spaced, upper case. */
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
        "font-mono text-[12px] tracking-[0.06em] uppercase",
        tone === "page" ? "text-ink-dim" : "text-cosmos-text-dim",
        className,
      )}
    >
      {children}
    </div>
  );
}
