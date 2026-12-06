"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button, buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import Link from "next/link";
import type { JSX } from "react";

/**
 * A screen that threw while rendering. The message of the error is not shown: it is the
 * framework's or a library's text, written for a developer, and it can quote a value a screen
 * must never print. The digest is the reference an administrator can find in the server log.
 */
export default function ScreenError({
  error,
  reset,
}: {
  readonly error: Error & { readonly digest?: string };
  readonly reset: () => void;
}): JSX.Element {
  return (
    <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <Card className="max-w-[640px]">
        <Alert tone="err" title="Something went wrong on this screen">
          The screen could not be drawn. Nothing was changed by it: a read that fails writes
          nothing. Try again, and if it keeps failing give the administrator the reference below.
        </Alert>
        {error.digest === undefined ? null : (
          <p className="mt-3 font-mono text-sm text-ink-muted">Reference {error.digest}</p>
        )}
        <div className="mt-4 flex flex-wrap gap-3">
          <Button onClick={reset}>Try again</Button>
          <Link href="/policies" className={buttonClassName({ variant: "secondary" })}>
            Go to Policies
          </Link>
        </div>
      </Card>
    </div>
  );
}
