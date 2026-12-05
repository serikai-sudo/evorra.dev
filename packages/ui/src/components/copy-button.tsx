"use client";

import { useEffect, useState, type ReactNode } from "react";

import { Button, type ButtonSize } from "./button";

/**
 * Copies one value, a digest or an address, and says so. The outcome is spoken through a live
 * region and shown for a moment; a clipboard that refuses (an insecure origin, a denied
 * permission) is reported as a failure, never as a silent success.
 */
export function CopyButton({
  value,
  label = "Copy",
  size = "sm",
  className,
}: {
  readonly value: string;
  /** The visible verb; the accessible name adds what is copied. */
  readonly label?: string;
  readonly size?: ButtonSize;
  readonly className?: string;
}): ReactNode {
  const [outcome, setOutcome] = useState<"idle" | "copied" | "failed">("idle");

  useEffect(() => {
    if (outcome === "idle") {
      return undefined;
    }
    const timer = setTimeout(() => {
      setOutcome("idle");
    }, 1500);
    return () => {
      clearTimeout(timer);
    };
  }, [outcome]);

  const copy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(value);
      setOutcome("copied");
    } catch {
      setOutcome("failed");
    }
  };

  return (
    <span className="inline-flex items-center gap-2">
      <Button
        variant="ghost"
        size={size}
        className={className}
        onClick={() => {
          void copy();
        }}
      >
        {label}
      </Button>
      <span aria-live="polite" className="text-sm text-ink-soft">
        {outcome === "copied" ? "Copied" : outcome === "failed" ? "Copy failed" : ""}
      </span>
    </span>
  );
}
