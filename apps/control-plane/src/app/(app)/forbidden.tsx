import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

/**
 * What a signed-in reviewer sees on a screen that changes the register: a real 403, inside the
 * shell they are already in, saying what their role can do. Rendered by Next when a page calls
 * `forbidden()`.
 */
export default function Forbidden(): JSX.Element {
  return (
    <>
      <ScreenHeader
        title="Operator access required"
        subtitle="This screen changes the policy register or the agent workspace, and your account may only read."
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <Card className="max-w-[640px]">
          <p className="text-body text-ink-muted">
            A reviewer can read the policies, the live server, the report for the regulator and the
            activity log. Proposing or approving a policy, and the agent workspace, need the
            operator role. An administrator of this deployment grants it.
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            <Link href="/policies" className={buttonClassName({ variant: "primary" })}>
              Back to Policies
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
