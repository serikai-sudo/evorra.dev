import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX, ReactNode } from "react";

import type { ChipTone } from "./status-chip";

const TONES: Readonly<Record<ChipTone, string>> = {
  green: "bg-swamp-200 text-swamp-700",
  red: "bg-brick-200 text-brick-500",
  yellow: "bg-ochre-200 text-ochre-500",
};

/** Rounded square behind an icon: 56px on policy cards, 36px on attack tiles. */
export function IconChip({
  tone,
  size = "large",
  children,
}: {
  readonly tone: ChipTone;
  readonly size?: "large" | "small";
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <div
      aria-hidden="true"
      className={cn(
        "flex shrink-0 items-center justify-center",
        size === "large" ? "size-14 rounded-[14px]" : "size-9 rounded-[10px]",
        TONES[tone],
      )}
    >
      {children}
    </div>
  );
}
