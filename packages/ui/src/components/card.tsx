import type { ComponentPropsWithoutRef, ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * The one surface every panel sits on. On a white page a card is told apart by its line and a
 * faint shadow rather than by a darker page behind it.
 *
 * `data-*` and the rest pass through, so a test id stays on the element the test looks for. They
 * did not until this step: the props were a closed object of three, and a hyphenated JSX attribute
 * is not checked against a component's props, so four `data-testid`s on cards across the screens
 * were dropped in silence with nothing for `tsc` to say about it.
 */
export function Card({
  children,
  className,
  padded = true,
  ...rest
}: ComponentPropsWithoutRef<"div"> & {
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
      {...rest}
    >
      {children}
    </div>
  );
}
