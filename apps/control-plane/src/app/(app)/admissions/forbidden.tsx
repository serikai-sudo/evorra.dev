import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

/**
 * The 403 of this segment. The group's boundary says "Operator access required", which would be
 * wrong here twice: an operator may still be refused, and so may an admin, because the screen asks
 * for a place on the admissions reviewer list as well as for the role.
 */
export default function AdmissionsForbidden(): JSX.Element {
  return (
    <>
      <ScreenHeader
        title="Admissions reviewers only"
        subtitle="This screen decides which companies become tenants of this deployment."
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <Card className="max-w-[640px]">
          <p className="text-body text-ink-muted">
            The application register belongs to the platform, not to a workspace, so a workspace
            role is not enough to open it. The deployment names who reviews admissions; ask whoever
            runs it to add you.
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            <Link href="/policies" className={buttonClassName({ variant: "primary" })}>
              Back to Policies
            </Link>
          </div>
        </Card>
      </div>
    </>
  );
}
