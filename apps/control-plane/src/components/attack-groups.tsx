import { Card } from "@mcpshield/ui/components/card";
import { Section } from "@mcpshield/ui/components/section";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { JSX } from "react";

import type { AttackGroup } from "@/lib/attack-theater-view";

/**
 * The twenty attacks in six sections: one card per attack with its id, its outcome and one
 * sentence on what defeating it means. A vacuous defeat says so on the card: the target gave the
 * attack nothing to work on, and that is not the same as the attack having failed.
 */
export function AttackGroups({ groups }: { readonly groups: readonly AttackGroup[] }): JSX.Element {
  return (
    <div className="flex flex-col gap-8">
      {groups.map((group) => (
        <Section key={group.category} title={group.label} note={group.summary}>
          <ul className="grid gap-3 sm:grid-cols-2" data-testid="attack-group">
            {group.cards.map((card) => (
              <li key={card.id}>
                <Card className="h-full p-4 sm:p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-sm break-all text-ink-strong">{card.id}</span>
                    <StatusPill tone={card.tone}>{card.label}</StatusPill>
                  </div>
                  <p className="mt-2 text-sm text-ink-muted">{card.description}</p>
                  {card.vacuous ? (
                    <p className="mt-2 text-sm text-ink-soft">
                      Defeated with nothing to attack: the target gave this attack no material.
                    </p>
                  ) : null}
                </Card>
              </li>
            ))}
          </ul>
        </Section>
      ))}
    </div>
  );
}
