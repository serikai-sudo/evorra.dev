import type { ReactNode } from "react";

import { Badge, type BadgeTone } from "./badge";

export type StatusTone = "ok" | "warn" | "err" | "info" | "accent" | "neutral";

const TONE: Readonly<Record<StatusTone, BadgeTone>> = {
  ok: "success",
  warn: "warn",
  err: "err",
  info: "info",
  accent: "accent",
  neutral: "neutral",
};

/** A short state next to the thing it describes. The dot carries the color at a glance. */
export function StatusPill({
  children,
  tone,
  dot = true,
  className,
}: {
  readonly children: ReactNode;
  readonly tone: StatusTone;
  readonly dot?: boolean;
  readonly className?: string;
}): ReactNode {
  return (
    <Badge tone={TONE[tone]} dot={dot} className={className}>
      {children}
    </Badge>
  );
}
