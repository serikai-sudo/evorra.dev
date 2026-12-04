"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { Field, Input } from "@mcpshield/ui/components/field";
import { PasswordInput } from "@mcpshield/ui/components/password-input";
import type { JSX } from "react";
import { useActionState } from "react";

import {
  signInWithPassword,
  signUpWithEmail,
  verifyMfa,
  type SignInState,
} from "@/app/signin/actions";
import { NOT_READY_COPY } from "@/lib/sign-in-view";

const IDLE: SignInState = { status: "idle" };

function Problem({ state }: { readonly state: SignInState }): JSX.Element | null {
  if (state.status === "idle") {
    return null;
  }
  return (
    <Alert tone="err" data-testid="sign-in-problem">
      {state.status === "misconfigured" ? NOT_READY_COPY : state.message}
    </Alert>
  );
}

export function SignInForm(): JSX.Element {
  const [state, action, pending] = useActionState(signInWithPassword, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <Field label="Work email" required>
        {(control) => (
          <Input {...control} name="email" type="email" autoComplete="username" maxLength={256} />
        )}
      </Field>
      <Field label="Password" required>
        {(control) => (
          <PasswordInput
            {...control}
            name="password"
            autoComplete="current-password"
            maxLength={1024}
          />
        )}
      </Field>
      <Button type="submit" loading={pending} block className="mt-1">
        {pending ? "Checking…" : "Continue to two-factor"}
      </Button>
      <p className="text-sm text-ink-muted">Then a code from your authenticator app.</p>
    </form>
  );
}

export function TotpForm(): JSX.Element {
  const [state, action, pending] = useActionState(verifyMfa, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <Field label="Six digit code" required>
        {(control) => (
          <Input
            {...control}
            name="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="\d{6}"
            maxLength={6}
            autoFocus
            className="text-center font-mono text-h2 tracking-[0.4em]"
          />
        )}
      </Field>
      <Button type="submit" loading={pending} block>
        {pending ? "Checking…" : "Verify and sign in"}
      </Button>
      <p className="text-sm text-ink-muted">The code changes every 30 seconds.</p>
    </form>
  );
}

/** Hosted mode only; the page that renders it does not exist in operator mode. */
export function SignUpForm(): JSX.Element {
  const [state, action, pending] = useActionState(signUpWithEmail, IDLE);
  return (
    <form action={action} className="flex flex-col gap-4">
      <Problem state={state} />
      <Field label="Work email" required>
        {(control) => (
          <Input {...control} name="email" type="email" autoComplete="username" maxLength={256} />
        )}
      </Field>
      <Field label="Password (12 or more characters)" required>
        {(control) => (
          <PasswordInput
            {...control}
            name="password"
            autoComplete="new-password"
            minLength={12}
            maxLength={1024}
          />
        )}
      </Field>
      <Button type="submit" loading={pending} block className="mt-1">
        {pending ? "Creating…" : "Create account"}
      </Button>
      <p className="text-sm text-ink-muted">Read-only access to this demo. No second factor.</p>
    </form>
  );
}
