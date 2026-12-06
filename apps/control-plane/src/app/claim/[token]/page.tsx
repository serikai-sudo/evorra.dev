import { totpEnrollmentUri } from "@mcpshield/identity";
import { Alert } from "@mcpshield/ui/components/alert";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { operatorAccounts } from "@mcpshield/db";
import { eq } from "drizzle-orm";
import { readOperatorIdentity } from "@/lib/session";
import { ClaimForm, ExistingInviteForm } from "@/components/claim-form";
import { readDatabaseConfig } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import {
  CLAIM_HEADING,
  CLAIM_ISSUER,
  CLAIM_LEAD,
  claimPageView,
  TERMINAL_COPY,
  TERMINAL_HEADING,
  type ClaimEnrolment,
} from "@/lib/claim-view";
import { mintClaimTotpEnvelope } from "@/lib/claim-totp";
import { encodeQrMatrix } from "@/lib/qr-encode";
import { readPendingInvite, workspaceForInvite, type PendingInvite } from "@/lib/invite-link";
import { getOperatorAuth } from "@/lib/operator-auth";
import { KEYS_NOT_SET_COPY } from "@/lib/sign-in-view";

export const metadata: Metadata = { title: "Set up your account" };

/**
 * Rendered per request, never prerendered: it reads the register, the operator keys and the clock
 * of the running server, and it mints a key that is only valid for the next fifteen minutes.
 *
 * No `loading.tsx` and no Suspense on this segment. A fallback would stream a 200 before the page
 * has decided anything, and this page's whole job is to decide whether the link in the address bar
 * still means something.
 */
export const dynamic = "force-dynamic";

type Props = { readonly params: Promise<{ readonly token: string }> };

/**
 * Everything the page needs, read outside the component: the clock belongs here and not in a
 * render, and the key this mints is only good for the next fifteen minutes.
 *
 * A key that cannot be minted leaves `enrolment` undefined, which the view treats as a dead link
 * rather than as an empty form — the envelope is what proves at submit time that the key came
 * from this console, so a form without one could not succeed.
 */
async function loadClaim(token: string): Promise<{
  readonly existing?: boolean;
  readonly keysConfigured: boolean;
  readonly invite: PendingInvite | undefined;
  readonly enrolment: ClaimEnrolment | undefined;
}> {
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  if (!auth.ok || database.kind !== "present") {
    return { keysConfigured: auth.ok, invite: undefined, enrolment: undefined };
  }
  const db = sharedDatabase(database.value);
  const workspace = await workspaceForInvite(db, token);
  if (!workspace) return { keysConfigured: true, invite: undefined, enrolment: undefined };
  const invite = await readPendingInvite(
    { db: sharedDatabase(database.value, workspace), clock: Date.now },
    token,
  );
  if (invite === undefined) {
    return { keysConfigured: true, invite: undefined, enrolment: undefined };
  }
  const [account] = await db
    .select({ sub: operatorAccounts.sub })
    .from(operatorAccounts)
    .where(eq(operatorAccounts.sub, invite.sub))
    .limit(1);
  if (account) return { keysConfigured: true, invite, existing: true, enrolment: undefined };
  const minted = mintClaimTotpEnvelope({
    sub: invite.sub,
    tokenHash: invite.tokenHash,
    now: Date.now(),
    signer: auth.signer,
  });
  if (!minted.ok) {
    return { keysConfigured: true, invite, enrolment: undefined };
  }
  // Assembled here rather than in the view model: this is the one helper that builds an
  // `otpauth://` string, and it comes from a package the browser bundle cannot hold.
  const uri = totpEnrollmentUri({
    issuer: CLAIM_ISSUER,
    account: invite.sub,
    secretBase32: minted.secret,
  });
  return {
    keysConfigured: true,
    invite,
    enrolment: {
      secret: minted.secret,
      envelope: minted.envelope,
      uri,
      // Encoded here for the same reason, and for one more: the encoder has no business in a
      // browser bundle when the server has already computed the answer. The form receives the
      // modules, not the encoder. A refusal here costs the square and nothing else.
      qr: encodeQrMatrix(uri),
    },
  };
}

/**
 * Accepting an invitation: the one screen where somebody who has no account yet sets the two
 * secrets of their own account. Public by construction — it sits outside the console's route
 * group, so there is no session to read and none is asked for.
 *
 * The token in the address is the whole credential, so the page says as little as it can: one
 * sentence for a link that is absent, lapsed or already spent, with no way to tell which.
 */
export default async function ClaimPage({ params }: Props): Promise<JSX.Element> {
  const { token } = await params;
  const claim = await loadClaim(token);
  if (claim.existing && claim.invite) {
    const identity = await readOperatorIdentity();
    return (
      <>
        <h1 className="font-display text-h1 font-bold text-ink-strong">Join the workspace</h1>
        <p className="my-5 text-body text-ink-muted">This invitation is for {claim.invite.sub}.</p>
        {identity?.sub === claim.invite.sub ? (
          <ExistingInviteForm token={token} />
        ) : (
          <p className="text-body text-ink-muted">
            <Link href="/signin" className="text-accent-strong hover:underline">
              Sign in
            </Link>{" "}
            with that account, then reopen this invitation.
          </p>
        )}
      </>
    );
  }
  const view = claimPageView(claim);

  if (view.kind === "keys_not_set") {
    return (
      <>
        <h1 className="font-display text-h1 font-bold text-ink-strong">{CLAIM_HEADING}</h1>
        <Alert tone="err" data-testid="auth-misconfigured" className="mt-5">
          {KEYS_NOT_SET_COPY}
        </Alert>
      </>
    );
  }

  if (view.kind === "terminal") {
    return (
      <>
        <h1 className="font-display text-h1 font-bold text-ink-strong">{TERMINAL_HEADING}</h1>
        <Alert tone="err" data-testid="claim-terminal" className="mt-5">
          {TERMINAL_COPY}
        </Alert>
        <p className="mt-5 text-sm text-ink-muted">
          Ask whoever invited you for a new one.{" "}
          <Link href="/signin" className="text-accent-strong underline underline-offset-2">
            Already have an account? Sign in
          </Link>
          .
        </p>
      </>
    );
  }

  return (
    <>
      <h1 className="font-display text-h1 font-bold text-ink-strong">{CLAIM_HEADING}</h1>
      <p className="mt-2 max-w-[56ch] text-body text-ink-muted">{CLAIM_LEAD}</p>
      <Facts layout="rows" className="mt-5 mb-7 border-y border-line-soft">
        <Fact label="Account" row mono>
          {view.sub}
        </Fact>
        <Fact label="Role" row>
          {view.role}
        </Fact>
      </Facts>
      <ClaimForm
        token={token}
        envelope={view.envelope}
        grouped={view.grouped}
        secret={view.secret}
        uri={view.uri}
        qr={view.qr}
      />
    </>
  );
}
