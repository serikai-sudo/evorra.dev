import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

/**
 * The 403 of this segment, and the reason it is not the group's.
 *
 * The group's boundary says "Operator access required", which is true of the screens that change
 * the policy register. It would be a lie here: an operator refused from this screen already has
 * the operator role, and telling them to go and get it would send them to ask for something they
 * hold. This screen needs admin, so this is the boundary that says so.
 */
export default function TeamForbidden(): JSX.Element {
  return (
    <>
      <ScreenHeader
        title="Admin access required"
        subtitle="This screen decides who can sign in to this deployment, so it is an administrator's."
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <Card className="max-w-[640px]">
          <p className="text-body text-ink-muted">
            Inviting somebody, withdrawing an invitation and deactivating a member all change who
            has access, so they need the admin role. An operator can propose and approve policy
            versions on Governance, and read everything a reviewer can.
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            <Link href="/governance" className={buttonClassName({ variant: "primary" })}>
              Back to Governance
            </Link>
            <Link href="/activity" className={buttonClassName({ variant: "secondary" })}>
              Open Activity
            </Link>
          </div>
        </Card>
      </div>
    </>
  );
}
