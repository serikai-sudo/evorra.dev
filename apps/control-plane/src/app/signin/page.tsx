import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { SignInForm } from "@/components/sign-in-form";
import { SignInPanel } from "@/components/sign-in-panel";
import { getAuthMode } from "@/lib/auth-mode";
import { getOperatorAuth } from "@/lib/operator-auth";
import { signInView } from "@/lib/sign-in-view";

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
    <div className="grid min-h-screen lg:grid-cols-2">
      <SignInPanel />

      <main className="flex items-center justify-center px-8 py-14">
        <div className="w-full max-w-[380px]">
          <h1 className="font-display text-[28px] leading-tight font-bold text-ink-strong">
            Sign in
          </h1>
          <p className="mt-2 mb-7 text-[14px] text-ink-muted">{view.copy}</p>
          {view.problem === undefined ? null : (
            <p
              role="alert"
              data-testid="sign-in-problem"
              className="mb-4 rounded-lg bg-err-bg px-3.5 py-2.5 text-[13px] text-err-fg"
            >
              {view.problem}
            </p>
          )}
          {configured ? (
            <>
              {view.google ? (
                // A plain anchor, not `Link`: a prefetched `/api/auth/google` would start a flow
                // and set a cookie on hover.
                <a
                  href="/api/auth/google"
                  data-testid="google-sign-in"
                  className="mb-5 flex items-center justify-center rounded-lg border border-beige-line-strong bg-beige-surface px-4 py-2.5 text-[14px] font-medium text-ink-strong hover:border-accent"
                >
                  Continue with Google
                </a>
              ) : null}
              <SignInForm />
              {view.signup ? (
                <p className="mt-6 text-[13px] text-ink-soft">
                  New here?{" "}
                  <Link href="/signin/signup" className="text-accent">
                    Create an account
                  </Link>
                </p>
              ) : null}
            </>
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
        </div>
      </main>
    </div>
  );
}
