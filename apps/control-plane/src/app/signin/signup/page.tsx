import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import { SignUpForm } from "@/components/sign-in-form";
import { SignInPanel } from "@/components/sign-in-panel";
import { getAuthMode } from "@/lib/auth-mode";
import { getOperatorAuth } from "@/lib/operator-auth";

export const metadata: Metadata = { title: "Create an account" };

/** Reads the mode from the running server, so it cannot be prerendered. */
export const dynamic = "force-dynamic";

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
    <div className="grid min-h-screen lg:grid-cols-2">
      <SignInPanel />

      <main className="flex items-center justify-center px-8 py-14">
        <div className="w-full max-w-[380px]">
          <h1 className="font-display text-[28px] leading-tight font-bold text-ink-strong">
            Create an account
          </h1>
          <p className="mt-2 mb-7 text-[14px] text-ink-muted">
            Reviewer access to this demo. Operators are invited by an administrator and sign in with
            a second factor.
          </p>
          {domains === undefined ? null : (
            <p className="mb-5 text-[13px] text-ink-soft">
              Addresses at {domains.join(", ")} only.
            </p>
          )}
          {configured ? (
            <SignUpForm />
          ) : (
            <p
              role="alert"
              data-testid="auth-misconfigured"
              className="rounded-lg bg-err-bg px-4 py-3 text-[13.5px] text-err-fg"
            >
              Authentication is not configured on this deployment, so nobody can sign in. An
              administrator sets the operator session key, audience, trusted issuers and TOTP key.
            </p>
          )}
          <p className="mt-6 text-[13px] text-ink-soft">
            Already have an account?{" "}
            <Link href="/signin" className="text-accent">
              Sign in
            </Link>
          </p>
        </div>
      </main>
    </div>
  );
}
