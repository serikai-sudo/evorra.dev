"use client";

import { Button, buttonClassName } from "@mcpshield/ui/components/button";
import Link from "next/link";
import { useState, type JSX } from "react";

import { SignInForm } from "@/components/sign-in-form";

/**
 * What the sign-in page offers, and in which order.
 *
 * Operator mode has one way in, so it gets the form and nothing else: the same markup the page
 * rendered before hosted mode existed, with no screen in front of it to click through. Hosted mode
 * has three, and stacking them put a password form in front of a visitor who may want none of it,
 * so it asks first and shows the form when asked for.
 *
 * The choice lives in this client component rather than in the URL: a second route for "the form"
 * would be a second page that can be linked, bookmarked and arrived at out of order, for a decision
 * that is worth one click and no history entry.
 */
export function SignInEntry({
  google,
  signup,
}: {
  readonly google: boolean;
  readonly signup: boolean;
}): JSX.Element {
  const [view, setView] = useState<"choice" | "email">("choice");

  if (!google && !signup) {
    return <SignInForm />;
  }

  if (view === "email") {
    return (
      <>
        <Button
          variant="ghost"
          size="sm"
          className="mb-3 -ml-3"
          onClick={() => {
            setView("choice");
          }}
        >
          Back
        </Button>
        <SignInForm />
      </>
    );
  }

  return (
    <>
      <div className="flex flex-col gap-3">
        <Button
          block
          onClick={() => {
            setView("email");
          }}
        >
          Sign in with email
        </Button>
        {google ? (
          // A plain anchor, not `Link`: a prefetched `/api/auth/google` would start a flow
          // and set a cookie on hover.
          <a
            href="/api/auth/google"
            data-testid="google-sign-in"
            className={buttonClassName({ variant: "secondary", block: true })}
          >
            Continue with Google
          </a>
        ) : null}
      </div>
      {signup ? (
        <p className="mt-6 text-sm text-ink-muted">
          New here?{" "}
          <Link href="/signin/signup" className="font-medium text-accent hover:underline">
            Create an account
          </Link>
        </p>
      ) : null}
    </>
  );
}
