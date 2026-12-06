"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Button } from "@mcpshield/ui/components/button";
import { Field, Select } from "@mcpshield/ui/components/field";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { useActionState, useState, type JSX } from "react";

import { proposeRoleChangeAction } from "@/app/(app)/team/actions";
import {
  PROMOTION_NOTE,
  PROMOTION_REMAINING_NOTE,
  PROMOTION_SUBJECT_NOTE,
  PROPOSE_ROLE_TEXT,
  PROPOSE_ROLE_TONE,
  REMAINING_CHOICES,
  ROLE_CHANGE_CHOICES,
  type MemberView,
  type ProposeRoleState,
} from "@/lib/team-view";

/**
 * Proposing a change to who holds `admin`.
 *
 * The form carries a **direction**, not a set of roles. Both sides of the change are computed by
 * the writer from the subject's row under its lock, so the second admin approves a transition from
 * what the register actually held rather than from whatever this form could have named.
 *
 * Revoking asks what the subject keeps, because `operator_accounts.roles` must hold at least one
 * role and somebody who holds only `admin` has to land somewhere. Choosing for them here would be
 * the console deciding what they may still do, so the field is required and visible.
 *
 * Nothing here is a security boundary: the action asks `operatorAdmin` itself, and the writer
 * re-reads the register. Who is acting comes from the session, never from this form.
 */

const IDLE: ProposeRoleState = { status: "idle" };

/** One direction, as a card you can click anywhere on. */
function ChangeCard({
  kind,
  title,
  summary,
  checked,
  onPick,
}: {
  readonly kind: string;
  readonly title: string;
  readonly summary: string;
  readonly checked: boolean;
  readonly onPick: () => void;
}): JSX.Element {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-line-strong px-3.5 py-3 hover:bg-surface-2 has-[:checked]:border-accent has-[:checked]:bg-accent-soft">
      <input
        type="radio"
        name="change"
        value={kind}
        checked={checked}
        onChange={onPick}
        className="mt-0.5 size-4 accent-accent"
      />
      <span className="flex flex-col gap-0.5">
        <span className="text-body font-semibold text-ink-strong">{title}</span>
        <span className="text-sm text-ink-soft">{summary}</span>
      </span>
    </label>
  );
}

export function ProposeRoleChange({
  candidates,
}: {
  readonly candidates: readonly MemberView[];
}): JSX.Element {
  const [state, action, pending] = useActionState(proposeRoleChangeAction, IDLE);
  // Controlled only so that the "what they keep" field appears for a revocation. The value still
  // travels as the radio's own `change` field, so the server reads the form, not this state.
  const [kind, setKind] = useState<string>(ROLE_CHANGE_CHOICES[0].kind);

  return (
    <form action={action} data-testid="propose-role-form" className="flex flex-col gap-4">
      {state.status === "refused" ? (
        <Alert tone={PROPOSE_ROLE_TONE[state.code]} data-testid="propose-role-problem">
          {PROPOSE_ROLE_TEXT[state.code]}
        </Alert>
      ) : null}
      {state.status === "proposed" ? (
        <div
          data-testid="propose-role-created"
          className="flex flex-wrap items-center gap-2 rounded-xl border border-accent-ring bg-accent-soft px-4 py-3"
        >
          <StatusPill tone="ok">waiting for a second admin</StatusPill>
          <span className="font-mono text-sm break-all text-ink">{state.subjectSub}</span>
          <span className="text-sm text-ink-muted">{state.toRoles.join(", ")}</span>
        </div>
      ) : null}

      <Field label="Member" hint={PROMOTION_SUBJECT_NOTE} required>
        {(control) => (
          <Select {...control} name="subjectSub" defaultValue="">
            <option value="" disabled>
              Choose a member…
            </option>
            {candidates.map((member) => (
              <option key={member.sub} value={member.sub}>
                {member.sub} ({member.role})
              </option>
            ))}
          </Select>
        )}
      </Field>

      <fieldset className="flex flex-col gap-2">
        <legend className="mb-2 text-sm font-medium text-ink-muted">Change</legend>
        {ROLE_CHANGE_CHOICES.map((choice) => (
          <ChangeCard
            key={choice.kind}
            kind={choice.kind}
            title={choice.title}
            summary={choice.summary}
            checked={kind === choice.kind}
            onPick={() => {
              setKind(choice.kind);
            }}
          />
        ))}
      </fieldset>

      {kind === "revoke" ? (
        <Field label="Role kept" hint={PROMOTION_REMAINING_NOTE} required>
          {(control) => (
            <Select {...control} name="remaining" defaultValue={REMAINING_CHOICES[0].role}>
              {REMAINING_CHOICES.map((choice) => (
                <option key={choice.role} value={choice.role}>
                  {choice.title}
                </option>
              ))}
            </Select>
          )}
        </Field>
      ) : null}

      <p className="max-w-[62ch] text-sm text-ink-soft">{PROMOTION_NOTE}</p>
      <Button
        type="submit"
        loading={pending}
        data-testid="propose-role-button"
        className="self-start"
      >
        {pending ? "Proposing…" : "Propose change"}
      </Button>
    </form>
  );
}
