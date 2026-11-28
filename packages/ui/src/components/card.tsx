import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * The one surface every panel sits on. A card is lighter than the page behind it, so the page
 * reads as the background and the card as the thing you work with.
 */
export function Card({
  children,
  className,
  padded = true,
}: {
  readonly children: ReactNode;
  readonly className?: string;
  /** Off when the card holds its own header and body rows, like a table. */
  readonly padded?: boolean;
}): ReactNode {
  return (
    <div
      className={cn(
        "rounded-2xl border border-beige-line bg-beige-surface",
        "shadow-[0_1px_2px_rgba(27,21,38,0.04),0_10px_26px_rgba(27,21,38,0.03)]",
        padded && "p-6",
        className,
      )}
    >
      {children}
    </div>
  );
}
