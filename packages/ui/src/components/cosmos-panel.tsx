import type { ReactNode } from "react";

import { cn } from "../lib/utils";
import { StarField } from "./star-field";

/**
 * A dark block inside the beige page. Used where the product speaks about itself: the landing
 * hero, a verify slab, the left half of sign in. It is never the page background, because the
 * design has one theme and this is a surface inside it, not a second theme.
 */
export function CosmosPanel({
  children,
  className,
  deep = false,
}: {
  readonly children: ReactNode;
  readonly className?: string;
  /** The darker shade, for a panel that fills most of the screen. */
  readonly deep?: boolean;
}): ReactNode {
  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-2xl border border-cosmos-line text-cosmos-text",
        deep ? "bg-cosmos-bg-deep" : "bg-cosmos-bg",
        className,
      )}
    >
      <StarField />
      <div className="relative">{children}</div>
    </div>
  );
}
