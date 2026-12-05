import { Alert } from "@mcpshield/ui/components/alert";
import Link from "next/link";
import type { Metadata } from "next";
import type { JSX } from "react";

import { SignInEntry } from "@/components/sign-in-entry";
import { getAuthMode } from "@/lib/auth-mode";
import { getOperatorAuth } from "@/lib/operator-auth";
import { CLAIMED_COPY, KEYS_NOT_SET_COPY, signInView } from "@/lib/sign-in-view";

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
  // The same discipline: compared to one literal, and nothing from the query string is rendered.
  const claimed = params["claimed"] === "1";
  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">Sign in</h1>
      <p className="mt-2 mb-7 text-body text-ink-muted">{view.copy}</p>
      {claimed ? (
        <Alert tone="success" data-testid="claimed-notice" className="mb-4">
          {CLAIMED_COPY}
        </Alert>
      ) : null}
      {view.problem === undefined ? null : (
        <Alert tone="err" data-testid="sign-in-problem" className="mb-4">
          {view.problem}
        </Alert>
      )}
      {configured ? (
        <SignInEntry google={view.google} signup={view.signup} />
      ) : (
        <Alert tone="err" data-testid="auth-misconfigured">
          {KEYS_NOT_SET_COPY}
        </Alert>
      )}
      {configured && view.signup ? (
        <Link
          href="/signin/organization"
          className="mt-6 block text-sm font-medium text-accent hover:underline"
        >
          Register an organization
        </Link>
      ) : null}
    </>
  );
}
