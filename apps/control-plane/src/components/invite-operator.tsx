"use client";

import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { useActionState, type JSX } from "react";

import { inviteOperatorAction, type InviteState } from "@/app/(app)/governance/actions";

/**
 * "Add a reader": the one path in the product that creates an account.
 *
 * The two secrets appear here once and are never fetched again. They arrive in this action's
 * state, which is also the only copy: the password is stored as a scrypt record and the seed is
 * sealed to the new address, so a second screen could not show them even if one existed.
 *
 * Only a `reviewer` can be created, and the form says why rather than leaving it to a comment.
 * Whoever creates an account sees its first password and this build has no way for the new
 * operator to change it, so an account that could approve would give one admin two approving
 * identities — on the screen whose whole subject is that two different people are needed.
 */

const IDLE: InviteState = { status: "idle" };

const PROBLEM: Readonly<Record<string, string>> = {
  forbidden: "Only an admin may create an account.",
  invalid: "That address cannot make an account.",
  role_not_grantable:
    "This form creates readers only. Somebody who may propose or approve is added by whoever administers the database.",
  inactive: "The register no longer lists your own account as active. Nothing was created.",
  taken: "An account with that address already exists.",
  rejected: "The register refused the account. Nothing was created.",
  unconfirmed:
    "The register did not answer, so the account may or may not exist. Look before trying again: the password and the seed for it are already gone.",
  unavailable: "The register or the operator keys are unavailable. Nothing was created.",
};

const FIELD =
  "w-full rounded-lg border border-beige-line-strong bg-beige-surface px-3.5 py-2.5 text-[13.5px] text-ink-strong outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent-ring";

/** The seed in groups of four, which is how it is typed into an authenticator. */
function grouped(secret: string): string {
  return (secret.match(/.{1,4}/gu) ?? []).join(" ");
}

function Created({ state }: { readonly state: InviteState }): JSX.Element | null {
  if (state.status !== "created") {
    return null;
  }
  return (
    <div
      data-testid="invite-created"
      className="flex flex-col gap-3 rounded-xl border border-accent-ring bg-accent-soft px-4 py-4"
    >
      <div className="flex flex-wrap items-center gap-2">
        <StatusPill tone="ok">account created</StatusPill>
        <span className="font-mono text-[12.5px] text-ink">{state.sub}</span>
      </div>
      <p className="text-[12.5px] leading-snug text-ink-muted">
        Hand these to the new reader now. They are shown once: the password is stored as a scrypt
        record and the seed is sealed to this address, so neither can be read back. There is no way
        yet for them to change the password, so you keep the ability to sign in as them. That is why
        this account can read and not approve.
      </p>
      <div className="flex flex-col gap-1">
        <MonoLabel>temporary password</MonoLabel>
        <code className="font-mono text-[15px] break-all text-ink-strong">
          {state.temporaryPassword}
        </code>
      </div>
      <div className="flex flex-col gap-1">
        <MonoLabel>authenticator seed · base32</MonoLabel>
        <code className="font-mono text-[14px] break-all text-ink-strong">
          {grouped(state.secretBase32)}
        </code>
      </div>
      <div className="flex flex-col gap-1">
        <MonoLabel>or paste this uri</MonoLabel>
        <code className="font-mono text-[11.5px] break-all text-ink-muted">{state.uri}</code>
      </div>
    </div>
  );
}

export function InviteOperator(): JSX.Element {
  const [state, action, pending] = useActionState(inviteOperatorAction, IDLE);
  const problem = state.status === "idle" ? undefined : PROBLEM[state.status];
  return (
    <form action={action} className="flex flex-col gap-3.5">
      {problem === undefined ? null : (
        <p
          role="alert"
          data-testid="invite-problem"
          className="rounded-lg bg-err-bg px-3.5 py-2.5 text-[12.5px] text-err-fg"
        >
          {problem}
        </p>
      )}
      <Created state={state} />
      <label className="flex flex-col gap-1.5">
        <span className="text-[12.5px] font-medium text-ink-muted">Work email</span>
        <input name="email" type="email" required maxLength={256} className={FIELD} />
      </label>
      <fieldset className="flex flex-col gap-2">
        <legend className="text-[12.5px] font-medium text-ink-muted">Role</legend>
        <label className="flex items-center gap-2.5 text-[13px] text-ink">
          <input
            type="checkbox"
            name="roles"
            value="reviewer"
            defaultChecked
            readOnly
            className="size-4 accent-accent"
          />
          <span className="font-medium">reviewer</span>
          <span className="text-[12.5px] text-ink-soft">may read the register and the reports</span>
        </label>
        <p
          data-testid="reader-only"
          className="max-w-[54ch] text-[12px] leading-snug text-ink-soft"
        >
          The only role this form grants. Somebody who may propose or approve a policy is added by
          whoever administers the database, because you would otherwise hold their credential and
          four eyes would mean one person twice.
        </p>
      </fieldset>
      <button
        type="submit"
        disabled={pending}
        aria-busy={pending}
        data-testid="invite-button"
        className="cursor-pointer rounded-lg bg-accent px-4 py-2.5 text-[13px] font-semibold text-beige-surface hover:bg-accent-strong disabled:cursor-default disabled:opacity-60"
      >
        {pending ? "Creating…" : "Create the account"}
      </button>
      <MonoLabel>readers only · creation is not in the audit chain yet</MonoLabel>
    </form>
  );
}
