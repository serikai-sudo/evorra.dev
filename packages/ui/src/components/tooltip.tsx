import { useId, type ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * A short line that appears on hover and on keyboard focus, and is linked to what it describes.
 *
 * Two shapes of child. Plain content (a truncated address, a badge) is wrapped in a focusable
 * span that carries `aria-describedby`, so a keyboard user can reach it. A control that is
 * focusable itself takes a render function and puts the `aria-describedby` on the control, so
 * there is one tab stop and not two.
 *
 * CSS only: no listeners, no portal, works in a Server Component.
 */
export function Tooltip({
  text,
  align = "start",
  className,
  children,
}: {
  readonly text: string;
  /** Which edge of the trigger the line hangs from. */
  readonly align?: "start" | "center";
  readonly className?: string;
  readonly children:
    ReactNode | ((described: { readonly "aria-describedby": string }) => ReactNode);
}): ReactNode {
  const id = useId();
  const focusable = typeof children === "function";
  return (
    <span
      className={cn("group relative inline-flex max-w-full", className)}
      {...(focusable ? {} : { tabIndex: 0, "aria-describedby": id })}
    >
      {focusable ? children({ "aria-describedby": id }) : children}
      <span
        role="tooltip"
        id={id}
        className={cn(
          "pointer-events-none absolute top-full z-50 mt-1.5 max-w-[min(80vw,32rem)] rounded-md bg-ink-strong px-2.5 py-1.5 text-sm break-all text-page opacity-0 shadow-md transition-opacity",
          "group-hover:opacity-100 group-focus-within:opacity-100",
          align === "center" ? "left-1/2 -translate-x-1/2" : "left-0",
        )}
      >
        {text}
      </span>
    </span>
  );
}
