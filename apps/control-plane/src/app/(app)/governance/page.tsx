import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

export const metadata: Metadata = { title: "Governance" };

/**
 * Operators, roles and the four-eyes state of every policy version. The mechanism exists in the
 * database and in `@mcpshield/identity`; this screen reads it in a later step.
 */
export default function GovernancePage(): JSX.Element {
  return (
    <>
      <ScreenHeader
        title="Governance"
        subtitle="Who may change a policy, and who approved the last change."
        mono="RBAC · MFA · FOUR-EYES"
      />
      <div className="px-10 py-8">
        <Card>
          <h2 className="font-display text-[18px] font-semibold text-ink-strong">
            Not reading the register yet
          </h2>
          <p className="mt-2 max-w-[70ch] text-[14px] text-ink-muted">
            Operator accounts, their roles and the signed policy versions are already stored, and
            the database refuses a version whose author approved it. This screen shows them once
            sign in is wired, because a governance page nobody has to sign in to is not governance.
          </p>
          <MonoLabel className="mt-4">admin &gt; operator &gt; reviewer</MonoLabel>
        </Card>
      </div>
    </>
  );
}
