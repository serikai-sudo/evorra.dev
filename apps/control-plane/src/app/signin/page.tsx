import { Alert } from "@mcpshield/ui/components/alert";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { SignInForm } from "@/components/sign-in-form";
import { getAuthMode } from "@/lib/auth-mode";
import { getOperatorAuth } from "@/lib/operator-auth";
import { KEYS_NOT_SET_COPY, signInView } from "@/lib/sign-in-view";

export const metadata: Metadata = { title: "Sign in" };

/**
 * Rendered per request, never prerendered. The operator keys and the mode live in the
 * environment of the running server, not of the build, so a prerendered copy of this page would
 * bake in "this deployment cannot sign anyone in" and keep saying it after the keys were set.
 */
export const dynamic = "force-dynamic";

type Props = {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
};

export default async function SignInPage({ searchParams }: Props): Promise<JSX.Element> {
  // Read once, on the server. A deployment whose keys are missing says so before the form takes
  // anything, because a form that cannot succeed should not collect a password.
  const configured = getOperatorAuth().ok;
  const params = await searchParams;
  // The only value read off the query string is compared to one literal; nothing is echoed.
  const view = signInView(getAuthMode(), params["google"] === "failed");
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Sign in</h1>
      <p className="mt-2 mb-7 text-body text-ink-muted">{view.copy}</p>
      {view.problem === undefined ? null : (
        <Alert tone="err" data-testid="sign-in-problem" className="mb-4">
          {view.problem}
        </Alert>
      )}
      {configured ? (
        <>
          {view.google ? (
            // A plain anchor, not `Link`: a prefetched `/api/auth/google` would start a flow
            // and set a cookie on hover.
            <a
              href="/api/auth/google"
              data-testid="google-sign-in"
              className={cn(buttonClassName({ variant: "secondary", block: true }), "mb-5")}
            >
              Continue with Google
            </a>
          ) : null}
          <SignInForm />
          {view.signup ? (
            <p className="mt-6 text-sm text-ink-muted">
              New here?{" "}
              <Link href="/signin/signup" className="font-medium text-accent hover:underline">
                Create an account
              </Link>
            </p>
          ) : null}
        </>
      ) : (
        <Alert tone="err" data-testid="auth-misconfigured">
          {KEYS_NOT_SET_COPY}
        </Alert>
      )}
    </>
  );
}
