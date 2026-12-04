import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * The one surface every panel sits on. On a white page a card is told apart by its line and a
 * faint shadow rather than by a darker page behind it.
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
        "rounded-2xl border border-line bg-surface shadow-sm",
        padded && "p-5 sm:p-6",
        className,
      )}
    >
      {children}
    </div>
  );
}
