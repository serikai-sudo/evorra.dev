import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { Metadata } from "next";
import type { JSX } from "react";

import { BrandMark } from "@/components/nav-icons";
import { SignInForm } from "@/components/sign-in-form";
import { getOperatorAuth } from "@/lib/operator-auth";

export const metadata: Metadata = { title: "Sign in" };

/**
 * Rendered per request, never prerendered. The operator keys live in the environment of the
 * running server, not of the build, so a prerendered copy of this page would bake in "this
 * deployment cannot sign anyone in" and keep saying it after the keys were set.
 */
export const dynamic = "force-dynamic";

/** The claims the left panel makes; each one is a mechanism this deployment actually runs. */
const CLAIMS = ["MFA", "RBAC", "AIR-GAPPED", "FOUR-EYES"];

export default function SignInPage(): JSX.Element {
  // Read once, on the server. A deployment whose keys are missing says so before the form takes
  // anything, because a form that cannot succeed should not collect a password.
  const configured = getOperatorAuth().ok;
  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <CosmosPanel deep className="flex flex-col justify-between rounded-none border-0 p-10">
        <div className="flex items-center gap-2.5 text-cosmos-star">
          <BrandMark size={24} />
          <span className="font-display text-[20px] font-bold tracking-[-0.02em] text-cosmos-text">
            evorra
          </span>
        </div>
        <div>
          <h2 className="max-w-[16ch] font-display text-[40px] leading-[1.08] font-bold">
            The console that changes your bank&apos;s rules
          </h2>
          <p className="mt-4 max-w-[46ch] text-[15px] leading-relaxed text-cosmos-text-muted">
            Changing a policy needs a person, a second factor and a second operator. Every one of
            those steps is written to the same signed log as the decisions it governs.
          </p>
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          {CLAIMS.map((claim) => (
            <MonoLabel key={claim} tone="cosmos">
              {claim}
            </MonoLabel>
          ))}
        </div>
      </CosmosPanel>

      <main className="flex items-center justify-center px-8 py-14">
        <div className="w-full max-w-[380px]">
          <h1 className="font-display text-[28px] leading-tight font-bold text-ink-strong">
            Sign in
          </h1>
          <p className="mt-2 mb-7 text-[14px] text-ink-muted">
            Operator accounts only. There is no self service here.
          </p>
          {configured ? (
            <SignInForm />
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
