import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

/** A console address with nothing behind it: an unknown id, a version the register cannot hold. */
export default function NotFound(): JSX.Element {
  return (
    <>
      <ScreenHeader
        title="There is nothing at this address"
        subtitle="The screen you asked for does not exist, or the id in the address is not one this deployment knows."
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <Card className="max-w-[640px]">
          <p className="text-body text-ink-muted">
            Nothing was changed. The list of policies and the activity log are the two places
            everything else is reached from.
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            <Link href="/policies" className={buttonClassName({ variant: "primary" })}>
              Go to Policies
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
