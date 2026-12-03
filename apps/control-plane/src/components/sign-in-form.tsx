"use client";

import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import type { JSX } from "react";
import { useActionState } from "react";

import {
  signInWithPassword,
  signUpWithEmail,
  verifyMfa,
  type SignInState,
} from "@/app/signin/actions";

const IDLE: SignInState = { status: "idle" };

function Problem({ state }: { readonly state: SignInState }): JSX.Element | null {
  if (state.status === "idle") {
    return null;
  }
  const text =
    state.status === "misconfigured"
      ? "This deployment cannot sign anyone in. Its operator keys are missing or malformed."
      : state.message;
  return (
    <p
      role="alert"
      data-testid="sign-in-problem"
      className="rounded-lg bg-err-bg px-3.5 py-2.5 text-[13px] text-err-fg"
    >
      {text}
    </p>
  );
}

const FIELD =
  "w-full rounded-lg border border-beige-line-strong bg-beige-surface px-3.5 py-2.5 text-[14px] text-ink-strong outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent-ring";

export function SignInForm(): JSX.Element {
  const [state, action, pending] = useActionState(signInWithPassword, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <label className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium text-ink-muted">Work email</span>
        <input
          name="email"
          type="email"
          autoComplete="username"
          required
          maxLength={256}
          className={FIELD}
        />
      </label>
      <label className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium text-ink-muted">Password</span>
        <input
          name="password"
          type="password"
          autoComplete="current-password"
          required
          maxLength={1024}
          className={FIELD}
        />
      </label>
      <button
        type="submit"
        disabled={pending}
        className="mt-1 rounded-lg bg-accent px-4 py-2.5 text-[14px] font-medium text-beige-surface hover:bg-accent-strong disabled:opacity-60"
      >
        {pending ? "Checking…" : "Continue to two-factor"}
      </button>
      <MonoLabel>password · then a code from your authenticator</MonoLabel>
    </form>
  );
}

export function TotpForm(): JSX.Element {
  const [state, action, pending] = useActionState(verifyMfa, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <label className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium text-ink-muted">Six digit code</span>
        <input
          name="code"
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="\d{6}"
          maxLength={6}
          required
          autoFocus
          className={`${FIELD} text-center font-mono text-[22px] tracking-[0.4em]`}
        />
      </label>
      <button
        type="submit"
        disabled={pending}
        className="rounded-lg bg-accent px-4 py-2.5 text-[14px] font-medium text-beige-surface hover:bg-accent-strong disabled:opacity-60"
      >
        {pending ? "Checking…" : "Verify and sign in"}
      </button>
      <MonoLabel>refreshes every 30s · RFC 6238</MonoLabel>
    </form>
  );
}

/** Hosted mode only; the page that renders it does not exist in operator mode. */
export function SignUpForm(): JSX.Element {
  const [state, action, pending] = useActionState(signUpWithEmail, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <label className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium text-ink-muted">Work email</span>
        <input
          name="email"
          type="email"
          autoComplete="username"
          required
          maxLength={256}
          className={FIELD}
        />
      </label>
      <label className="flex flex-col gap-1.5">
        <span className="text-[13px] font-medium text-ink-muted">
          Password (12 or more characters)
        </span>
        <input
          name="password"
          type="password"
          autoComplete="new-password"
          required
          minLength={12}
          maxLength={1024}
          className={FIELD}
        />
      </label>
      <button
        type="submit"
        disabled={pending}
        className="mt-1 rounded-lg bg-accent px-4 py-2.5 text-[14px] font-medium text-beige-surface hover:bg-accent-strong disabled:opacity-60"
      >
        {pending ? "Creating…" : "Create account"}
      </button>
      <MonoLabel>reviewer role · no second factor · demo only</MonoLabel>
    </form>
  );
}
