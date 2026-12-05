import { Card } from "@mcpshield/ui/components/card";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import type { JSX, ReactNode } from "react";

import type { UnavailableReason } from "@/lib/backend";

/**
 * One sentence per reason a backend gave no data. Plain words, and never the name or the value of
 * a setting: the screen is read by an operator, and the trail of what is set where belongs to the
 * administrator who set it.
 */
export const UNAVAILABLE_REASON: Readonly<Record<UnavailableReason, string>> = {
  not_configured: "No database is set up on this deployment, so there is nothing to read from.",
  misconfigured: "The database setting on this deployment is not valid, so nothing was read.",
  did_not_answer: "The database did not answer in time.",
  model_not_configured:
    "No language model is connected to this deployment, so a rule you write cannot be compiled here.",
  model_misconfigured:
    "The language-model settings on this deployment are not valid, so nothing was compiled.",
};

/**
 * The one block every screen shows when a backend that exists gave nothing. The title is the
 * screen's ("The policy register is unavailable"); the reason comes from the loader; the optional
 * line is what this screen would otherwise have shown and why it shows nothing instead.
 */
export function Unavailable({
  title,
  reason,
  level = 2,
  card = true,
  children,
}: {
  readonly title: string;
  readonly reason: UnavailableReason;
  /** `3` inside a card that already has its own `h2`. */
  readonly level?: 2 | 3;
  /** Off when the block sits inside a card of its own. */
  readonly card?: boolean;
  readonly children?: ReactNode;
}): JSX.Element {
  const Heading = level === 2 ? "h2" : "h3";
  const body = (
    <div data-testid="unavailable" data-reason={reason}>
      <div className="flex flex-wrap items-center gap-3">
        <Heading className="font-display text-h3 font-semibold text-ink-strong">{title}</Heading>
        <SourceBadge source="unavailable" />
      </div>
      <p className="mt-2 max-w-[70ch] text-body text-ink-muted">{UNAVAILABLE_REASON[reason]}</p>
      {children === undefined ? null : (
        <p className="mt-2 max-w-[70ch] text-sm text-ink-muted">{children}</p>
      )}
    </div>
  );
  return card ? <Card>{body}</Card> : body;
}
