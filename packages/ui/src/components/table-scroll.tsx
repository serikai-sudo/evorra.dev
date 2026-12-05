import type { ReactNode } from "react";

import { cn, focusRing } from "../lib/utils";

/**
 * The box around every table. A table wider than a phone scrolls sideways inside it instead of
 * being clipped by the card; the region is focusable and named, so a keyboard user can scroll it
 * and a screen reader says what it is.
 */
export function TableScroll({
  label,
  className,
  children,
}: {
  readonly label: string;
  readonly className?: string;
  readonly children: ReactNode;
}): ReactNode {
  return (
    <div
      role="region"
      aria-label={label}
      tabIndex={0}
      className={cn("w-full overflow-x-auto", focusRing, className)}
    >
      {children}
    </div>
  );
}
