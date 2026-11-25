import { cn } from "@mcpshield/ui/lib/utils";
import type { JSX, ReactNode } from "react";

/** Serif section title (h2) with an optional chip next to it and content on the right. */
export function SectionHeading({
  title,
  size = 28,
  chip,
  description,
  aside,
}: {
  readonly title: string;
  readonly size?: 28 | 26;
  readonly chip?: ReactNode;
  readonly description?: string;
  readonly aside?: ReactNode;
}): JSX.Element {
  return (
    <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
      <div>
        <div className="flex items-center gap-3">
          <h2
            className={cn(
              "font-serif leading-[1.2] font-normal text-ink-900",
              size === 28 ? "text-[28px] tracking-[-0.5px]" : "text-[26px] tracking-[-0.3px]",
            )}
          >
            {title}
          </h2>
          {chip}
        </div>
        {description === undefined ? null : (
          <p className="mt-1 text-xs text-ink-600">{description}</p>
        )}
      </div>
      {aside}
    </div>
  );
}

/** Small uppercase label at the top of a card ("YOUR VOCABULARY", "AUDIT LOG"). */
export function CardLabel({
  children,
  tone = "neutral",
  className,
}: {
  readonly children: ReactNode;
  readonly tone?: "neutral" | "danger";
  readonly className?: string;
}): JSX.Element {
  return (
    <div
      className={cn(
        "text-xs font-semibold tracking-[0.6px] uppercase",
        tone === "danger" ? "text-brick-500" : "text-ink-600",
        className,
      )}
    >
      {children}
    </div>
  );
}
