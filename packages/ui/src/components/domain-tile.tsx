import type { ReactNode } from "react";

import { cn } from "../lib/utils";

/**
 * How a security domain reads in the coverage map.
 *
 * `proven` is reserved: only domains 01 to 04 can reach it, because only they have a method a
 * prover can exhaust. A tile can show `enforced` for a signed mechanism, and `open` for a domain
 * nothing enforces yet. There is no shade in between, and an honest map needs none.
 */
export type DomainTone = "proven" | "enforced" | "open";

const TONE: Readonly<Record<DomainTone, string>> = {
  proven: "border-ok-dot/40 bg-ok-bg text-ok-fg",
  enforced: "border-accent-ring bg-accent-soft text-accent-strong",
  open: "border-beige-line-strong bg-beige-bg text-ink-soft",
};

export function DomainTile({
  id,
  label,
  tone,
  className,
}: {
  /** Two digits, as the registry names it. */
  readonly id: string;
  readonly label: string;
  readonly tone: DomainTone;
  readonly className?: string;
}): ReactNode {
  return (
    <div className={cn("rounded-xl border px-3 py-2.5", TONE[tone], className)}>
      <div className="font-mono text-[11px] tracking-[0.06em] opacity-70">{id}</div>
      <div className="mt-1 text-[12px] leading-tight font-semibold">{label}</div>
      <div className="mt-1.5 font-mono text-[10.5px] tracking-[0.05em] uppercase opacity-80">
        {tone}
      </div>
    </div>
  );
}
