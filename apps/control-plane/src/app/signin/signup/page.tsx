import { Alert } from "@mcpshield/ui/components/alert";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { SignUpForm } from "@/components/sign-in-form";
import { getAuthMode } from "@/lib/auth-mode";
import { getOperatorAuth } from "@/lib/operator-auth";
import { KEYS_NOT_SET_COPY } from "@/lib/sign-in-view";

export const metadata: Metadata = { title: "Create an account" };

/** Reads the mode from the running server, so it cannot be prerendered. */
export const dynamic = "force-dynamic";

/** "bank.example and partner.example", "bank.example", or the two-plus form with commas. */
function listDomains(domains: readonly string[]): string {
  if (domains.length <= 1) {
    return domains.join("");
  }
  return `${domains.slice(0, -1).join(", ")} and ${String(domains[domains.length - 1])}`;
}

/**
 * Email self-signup. Hosted mode only: in operator mode this path does not exist, and the page
 * says so with a 404 rather than with a form that would refuse everyone.
 */
export default function SignUpPage(): JSX.Element {
  const mode = getAuthMode();
  if (mode.kind !== "hosted") {
    notFound();
  }
  const configured = getOperatorAuth().ok;
  const domains = mode.allowedDomains;
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Create an account</h1>
      <p className="mt-2 mb-7 text-body text-ink-muted">
        Reviewer access to this demo. Operators are invited by an administrator and sign in with a
        second factor.
      </p>
      {domains === undefined ? null : (
        <p className="mb-5 text-sm text-ink-muted">
          Sign-up is open to work addresses at {listDomains(domains)}.
        </p>
      )}
      {configured ? (
        <SignUpForm />
      ) : (
        <Alert tone="err" data-testid="auth-misconfigured">
          {KEYS_NOT_SET_COPY}
        </Alert>
      )}
      <p className="mt-6 text-sm text-ink-muted">
        Already have an account?{" "}
        <Link href="/signin" className="font-medium text-accent hover:underline">
          Sign in
        </Link>
      </p>
    </>
  );
}
