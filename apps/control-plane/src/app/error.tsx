"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button, buttonClassName } from "@mcpshield/ui/components/button";
import Link from "next/link";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";

/** A public page that threw. The error's own text is not shown; see the console's `error.tsx`. */
export default function PublicError({
  error,
  reset,
}: {
  readonly error: Error & { readonly digest?: string };
  readonly reset: () => void;
}): JSX.Element {
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center px-5 py-6 sm:px-8 lg:px-10">
        <Link href="/" className="flex items-center gap-2.5 text-accent">
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-ink-strong">evorra</span>
        </Link>
      </header>
      <main className="flex flex-1 items-center px-5 pb-16 sm:px-8 lg:px-10">
        <div className="w-full max-w-[560px]">
          <Alert tone="err" title="Something went wrong">
            This page could not be drawn. Try again, and if it keeps failing give the administrator
            the reference below.
          </Alert>
          {error.digest === undefined ? null : (
            <p className="mt-3 font-mono text-sm text-ink-muted">Reference {error.digest}</p>
          )}
          <div className="mt-4 flex flex-wrap gap-3">
            <Button onClick={reset}>Try again</Button>
            <Link href="/" className={buttonClassName({ variant: "secondary" })}>
              Home
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
