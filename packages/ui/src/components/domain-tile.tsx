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
  proven: "border-success-line bg-success-bg text-success-fg",
  enforced: "border-accent-ring bg-accent-soft text-accent-strong",
  open: "border-line-strong bg-surface-2 text-ink-soft",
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
      <div className="font-mono text-label">{id}</div>
      <div className="mt-1 text-sm leading-tight font-semibold">{label}</div>
      <div className="mt-1.5 font-mono text-label uppercase">{tone}</div>
    </div>
  );
}
