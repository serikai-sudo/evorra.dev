"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { CopyButton } from "@mcpshield/ui/components/copy-button";
import { Field, Input } from "@mcpshield/ui/components/field";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { useActionState, type JSX } from "react";

import { inviteMemberAction } from "@/app/(app)/governance/actions";
// From `@/lib/instant`, not `@/lib/policies`: this is a client component, and that module reads
// `node:crypto`, which webpack will not put in a browser bundle.
import { utcInstant } from "@/lib/instant";
import {
  ADMIN_CHOICE,
  CREATED_EVENT,
  CREATED_HEADING,
  CREATED_NOTE,
  INVITE_TEXT,
  INVITE_TONE,
  ROLE_CHOICES,
  type InviteState,
} from "@/lib/invite-view";

/**
 * Inviting a member: the admin picks an address and a role, and gets a link to hand over.
 *
 * What the admin does not get is either of the new account's secrets. That is the whole reason
 * this screen replaced the one before it, where an admin typed the first password and read the
 * authenticator key off the page — and therefore kept the ability to sign in as the person they
 * had just created, which is not two people.
 */

const IDLE: InviteState = { status: "idle" };

/** One role, as a card you can click anywhere on. */
function RoleCard({
  role,
  title,
  summary,
  first,
}: {
  readonly role: string;
  readonly title: string;
  readonly summary: string;
  readonly first: boolean;
}): JSX.Element {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-line-strong px-3.5 py-3 hover:bg-surface-2 has-[:checked]:border-accent has-[:checked]:bg-accent-soft">
      <input
        type="radio"
        name="role"
        value={role}
        defaultChecked={first}
        className="mt-0.5 size-4 accent-accent"
      />
      <span className="flex flex-col gap-0.5">
        <span className="text-body font-semibold text-ink-strong">{title}</span>
        <span className="text-sm text-ink-soft">{summary}</span>
      </span>
    </label>
  );
}

/**
 * The link, once. It lives in this action's state and nowhere else: the register keeps only the
 * token's hash, so a refresh of this screen cannot produce it again and nor can anything else.
 */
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
        <StatusPill tone="ok">invitation created</StatusPill>
        <span className="font-mono text-sm break-all text-ink">{state.sub}</span>
      </div>
      <h4 className="text-sm font-semibold text-ink-strong">{CREATED_HEADING}</h4>
      <div className="flex flex-wrap items-center gap-2">
        <code
          data-testid="invite-link"
          className="min-w-0 flex-1 basis-60 rounded-lg border border-line bg-surface px-3 py-2.5 font-mono text-sm break-all text-accent-strong"
        >
          {state.link}
        </code>
        <CopyButton value={state.link} label="Copy link" />
      </div>
      <p className="max-w-[62ch] text-sm text-ink-muted">
        {CREATED_NOTE} It expires {utcInstant(state.expiresAt)}.
      </p>
      <MonoLabel>wrote {CREATED_EVENT} to the audit chain</MonoLabel>
    </div>
  );
}

export function InviteMember(): JSX.Element {
  const [state, action, pending] = useActionState(inviteMemberAction, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      {state.status === "refused" ? (
        <Alert tone={INVITE_TONE[state.code]} data-testid="invite-problem">
          {INVITE_TEXT[state.code]}
        </Alert>
      ) : null}
      <Created state={state} />
      <Field label="Work email" required>
        {(control) => <Input {...control} name="email" type="email" maxLength={256} />}
      </Field>
      <fieldset className="flex flex-col gap-2">
        <legend className="mb-2 text-sm font-medium text-ink-muted">Role</legend>
        {ROLE_CHOICES.map((choice, index) => (
          <RoleCard
            key={choice.role}
            role={choice.role}
            title={choice.title}
            summary={choice.summary}
            first={index === 0}
          />
        ))}
        {/*
          Admin is explained and not offered. There is no control in this row at all, so no form
          field could carry the value even from a console — and the register's own CHECK refuses
          it besides.
        */}
        <div
          data-testid="admin-not-invitable"
          className="flex items-start gap-3 rounded-xl border border-dashed border-line-strong px-3.5 py-3"
        >
          <span
            aria-hidden="true"
            className="mt-0.5 size-4 rounded-full border border-line-strong"
          />
          <span className="flex flex-col gap-0.5">
            <span className="text-body font-semibold text-ink-dim">{ADMIN_CHOICE.title}</span>
            <span className="text-sm text-ink-dim">{ADMIN_CHOICE.summary}</span>
          </span>
        </div>
      </fieldset>
      <Button type="submit" loading={pending} data-testid="invite-button" className="self-start">
        {pending ? "Creating…" : "Send invitation"}
      </Button>
    </form>
  );
}
