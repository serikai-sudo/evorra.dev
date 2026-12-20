"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { CopyButton } from "@mcpshield/ui/components/copy-button";
import { Field, Input } from "@mcpshield/ui/components/field";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { PasswordInput } from "@mcpshield/ui/components/password-input";
import { useActionState, type JSX, type ReactNode } from "react";

import { claimAccount } from "@/app/claim/[token]/actions";
import {
  CLAIM_FOOTER,
  CLAIM_IDLE,
  CLAIM_TEXT,
  CLAIM_TONE,
  CODE_HINT,
  PASSWORD_HINT,
  QR_LABEL,
  SEED_LEAD,
  SEED_LEAD_TEXT_ONLY,
  type ClaimState,
} from "@/lib/claim-view";
import type { QrMatrix } from "@/lib/qr-view";
import { TotpQr } from "@/components/totp-qr";

/**
 * The three steps of activating an account: a password of your own, an authenticator key of your
 * own, and a code proving the second one took.
 *
 * The key is on the page and in a hidden field, and both are the same secret: the visitor is the
 * person enrolling it, so showing it to them is the whole exercise. The hidden copy is an
 * envelope signed by this console and bound to this one invitation, which is what lets the
 * register believe at submit time that the key came from here and not from whoever is typing.
 */

/** One numbered step, so the form reads as a sequence rather than a wall of fields. */
function Step({
  index,
  title,
  level,
  children,
}: {
  readonly index: number;
  readonly title: string;
  /** One below whatever heads the form on its page, so the outline stays a tree. */
  readonly level: 2 | 3;
  readonly children: ReactNode;
}): JSX.Element {
  const Heading = level === 3 ? "h3" : "h2";
  return (
    <section className="flex flex-col gap-2.5">
      <Heading className="text-sm font-semibold text-ink-strong">
        <span className="text-accent-strong">{index}</span> · {title}
      </Heading>
      {children}
    </section>
  );
}

/** The seed half of an enrolment form, as the page computed it on the server. */
export type EnrolmentSeed = {
  readonly envelope: string;
  /** The key in groups of four, which is how it is typed in. */
  readonly grouped: string;
  /** The same key as one string, which is what a copy puts on the clipboard. */
  readonly secret: string;
  readonly uri: string;
  /**
   * The setup link as modules, encoded on the server, or nothing when the encoder refused. The
   * modules cross the boundary, never the encoder.
   */
  readonly qr: QrMatrix | undefined;
};

/**
 * The three steps, for any flow that creates an account with a password and an authenticator:
 * an invitation claim and the founder seat. What differs is the action, the hidden field naming
 * the thing being claimed, the sentences for each refusal, and the button and footer words.
 */
export function EnrolmentForm<TState>({
  action: submit,
  idle,
  problemOf,
  hidden,
  seed,
  submitLabel,
  pendingLabel,
  footer,
  stepLevel = 2,
}: {
  readonly action: (previous: Awaited<TState>, form: FormData) => Promise<TState>;
  readonly idle: Awaited<TState>;
  readonly problemOf: (
    state: Awaited<TState>,
  ) => { readonly tone: "warn" | "err"; readonly text: string } | undefined;
  readonly hidden: Readonly<Record<string, string>>;
  readonly seed: EnrolmentSeed;
  readonly submitLabel: string;
  readonly pendingLabel: string;
  readonly footer: string;
  readonly stepLevel?: 2 | 3;
}): JSX.Element {
  const [state, action, pending] = useActionState(submit, idle);
  const problem = problemOf(state);
  return (
    <form action={action} className="flex flex-col gap-6">
      {problem === undefined ? null : (
        <Alert tone={problem.tone} data-testid="claim-problem">
          {problem.text}
        </Alert>
      )}

      {Object.entries(hidden).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      <input type="hidden" name="envelope" value={seed.envelope} />

      <Step level={stepLevel} index={1} title="Choose a password">
        <Field label="Password" hint={PASSWORD_HINT} required>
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
        <Field label="Repeat password" required>
          {(control) => (
            <PasswordInput
              {...control}
              name="confirmPassword"
              autoComplete="new-password"
              minLength={12}
              maxLength={1024}
            />
          )}
        </Field>
      </Step>

      <Step level={stepLevel} index={2} title="Add a second factor">
        <p className="max-w-[56ch] text-sm text-ink-muted">
          {seed.qr === undefined ? SEED_LEAD_TEXT_ONLY : SEED_LEAD}
        </p>
        {seed.qr === undefined ? null : <TotpQr matrix={seed.qr} label={QR_LABEL} />}
        <div className="flex flex-col gap-1">
          <MonoLabel>authenticator key · base32</MonoLabel>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <code
              data-testid="claim-seed"
              className="rounded-lg border border-line bg-surface-2 px-2.5 py-2 font-mono text-body tracking-[0.08em] text-accent-strong"
            >
              {seed.grouped}
            </code>
            <CopyButton value={seed.secret} label="Copy key" />
          </div>
        </div>
        <div className="flex flex-col gap-1">
          <MonoLabel>or paste this setup link</MonoLabel>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <code className="min-w-0 font-mono text-sm break-all text-ink-muted">{seed.uri}</code>
            <CopyButton value={seed.uri} label="Copy link" />
          </div>
        </div>
      </Step>

      <Step level={stepLevel} index={3} title="Confirm with the 6-digit code">
        <Field label="Six digit code" hint={CODE_HINT} required>
          {(control) => (
            <Input
              {...control}
              name="totpCode"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="\d{6}"
              maxLength={6}
              className="max-w-[170px] font-mono text-h3 tracking-[0.3em]"
            />
          )}
        </Field>
      </Step>

      <div className="flex flex-col gap-4">
        <Button type="submit" loading={pending} data-testid="claim-button" className="self-start">
          {pending ? pendingLabel : submitLabel}
        </Button>
        <p className="max-w-[62ch] border-t border-line-soft pt-4 text-sm text-ink-dim">{footer}</p>
      </div>
    </form>
  );
}

function claimProblem(
  state: ClaimState,
): { readonly tone: "warn" | "err"; readonly text: string } | undefined {
  return state.status === "refused"
    ? { tone: CLAIM_TONE[state.code], text: CLAIM_TEXT[state.code] }
    : undefined;
}

export function ClaimForm({
  token,
  envelope,
  grouped,
  secret,
  uri,
  qr,
}: {
  readonly token: string;
} & EnrolmentSeed): JSX.Element {
  return (
    <EnrolmentForm
      action={claimAccount}
      idle={CLAIM_IDLE}
      problemOf={claimProblem}
      hidden={{ token }}
      seed={{ envelope, grouped, secret, uri, qr }}
      submitLabel="Activate account"
      pendingLabel="Activating…"
      footer={CLAIM_FOOTER}
    />
  );
}

export function ExistingInviteForm({ token }: { readonly token: string }): JSX.Element {
  const [state, action, pending] = useActionState(claimAccount, CLAIM_IDLE);
  return (
    <form action={action} className="flex flex-col items-start gap-4">
      <input type="hidden" name="token" value={token} />
      {state.status === "refused" ? (
        <Alert tone={CLAIM_TONE[state.code]}>{CLAIM_TEXT[state.code]}</Alert>
      ) : null}
      <Button type="submit" loading={pending}>
        Accept invitation
      </Button>
    </form>
  );
}
