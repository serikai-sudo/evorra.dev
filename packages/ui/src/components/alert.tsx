import type { ComponentPropsWithoutRef, ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * The one way a screen says something went right or wrong next to the thing it is about.
 *
 * An `err` alert has `role="alert"` and is announced at once; the other tones are `status`, which
 * is read when the user gets to it. `data-*` and the rest pass through, so a test id stays on the
 * element the test looks for.
 */

export type AlertTone = "info" | "success" | "warn" | "err";

const TONE: Readonly<Record<AlertTone, string>> = {
  info: "border-info-line bg-info-bg text-info-fg",
  success: "border-success-line bg-success-bg text-success-fg",
  warn: "border-warn-line bg-warn-bg text-warn-fg",
  err: "border-err-line bg-err-bg text-err-fg",
};

export function Alert({
  tone,
  title,
  role,
  className,
  children,
  ...rest
}: ComponentPropsWithoutRef<"div"> & {
  readonly tone: AlertTone;
  readonly title?: string;
}): ReactNode {
  return (
    <div
      role={role ?? (tone === "err" ? "alert" : "status")}
      className={cn("rounded-lg border px-3.5 py-2.5 text-sm", TONE[tone], className)}
      {...rest}
    >
      {title === undefined ? null : <strong className="block font-semibold">{title}</strong>}
      {children}
    </div>
  );
}
