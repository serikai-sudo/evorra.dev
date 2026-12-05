import type { ReactNode } from "react";

import { cn } from "../lib/utils";
import { StarField } from "./star-field";

/**
 * A dark block inside the white page. Used where the product speaks about itself: the landing
 * hero, a verify slab, the agents hero. It is never the page background, because the design has
 * one theme and this is a surface inside it, not a second theme.
 */
export function CosmosPanel({
  children,
  className,
}: {
  readonly children: ReactNode;
  readonly className?: string;
}): ReactNode {
  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-2xl border border-cosmos-line bg-cosmos-bg text-cosmos-text",
        className,
      )}
    >
      <StarField />
      <div className="relative">{children}</div>
    </div>
  );
}
