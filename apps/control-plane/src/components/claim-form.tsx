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
  children,
}: {
  readonly index: number;
  readonly title: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <section className="flex flex-col gap-2.5">
      <h2 className="text-sm font-semibold text-ink-strong">
        <span className="text-accent-strong">{index}</span> · {title}
      </h2>
      {children}
    </section>
  );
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
}): JSX.Element {
  const [state, action, pending] = useActionState(claimAccount, CLAIM_IDLE);
  return (
    <form action={action} className="flex flex-col gap-6">
      {state.status === "refused" ? (
        <Alert tone={CLAIM_TONE[state.code]} data-testid="claim-problem">
          {CLAIM_TEXT[state.code]}
        </Alert>
      ) : null}

      <input type="hidden" name="token" value={token} />
      <input type="hidden" name="envelope" value={envelope} />

      <Step index={1} title="Choose a password">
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

      <Step index={2} title="Add a second factor">
        <p className="max-w-[56ch] text-sm text-ink-muted">
          {qr === undefined ? SEED_LEAD_TEXT_ONLY : SEED_LEAD}
        </p>
        {qr === undefined ? null : <TotpQr matrix={qr} label={QR_LABEL} />}
        <div className="flex flex-col gap-1">
          <MonoLabel>authenticator key · base32</MonoLabel>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <code
              data-testid="claim-seed"
              className="rounded-lg border border-line bg-surface-2 px-2.5 py-2 font-mono text-body tracking-[0.08em] text-accent-strong"
            >
              {grouped}
            </code>
            <CopyButton value={secret} label="Copy key" />
          </div>
        </div>
        <div className="flex flex-col gap-1">
          <MonoLabel>or paste this setup link</MonoLabel>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <code className="min-w-0 font-mono text-sm break-all text-ink-muted">{uri}</code>
            <CopyButton value={uri} label="Copy link" />
          </div>
        </div>
      </Step>

      <Step index={3} title="Confirm with the 6-digit code">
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
          {pending ? "Activating…" : "Activate account"}
        </Button>
        <p className="max-w-[62ch] border-t border-line-soft pt-4 text-sm text-ink-dim">
          {CLAIM_FOOTER}
        </p>
      </div>
    </form>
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
