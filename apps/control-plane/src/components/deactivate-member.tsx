"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, useState, type JSX } from "react";

import { deactivateMemberAction } from "@/app/(app)/team/actions";
import {
  DEACTIVATE_CONFIRM,
  DEACTIVATE_TEXT,
  DEACTIVATE_TONE,
  DEACTIVATE_WARNING,
  type DeactivateState,
} from "@/lib/team-view";

/**
 * Taking one member's access away.
 *
 * Two presses, and the reason is in the words between them: there is no `operator_reactivated`
 * event type anywhere in this product, so nothing in the console can switch an account back on,
 * and §5.3 rules out doing it by hand in the database. One mis-click would therefore be permanent.
 * The confirm is a guard against a slip and nothing more — it is not a security boundary, which is
 * the action's own role check and the register's re-read under the chain lock.
 *
 * The address travels in a hidden field only to say *which* row; who is acting comes from the
 * session the action verifies, never from this form.
 */

const IDLE: DeactivateState = { status: "idle" };

export function DeactivateMember({ sub }: { readonly sub: string }): JSX.Element {
  const [state, action, pending] = useActionState(deactivateMemberAction, IDLE);
  const [armed, setArmed] = useState(false);

  return (
    <div className="flex flex-col items-start gap-1.5">
      {armed ? (
        <form action={action} className="flex flex-wrap items-center gap-2">
          <input type="hidden" name="sub" value={sub} />
          <Button
            type="submit"
            variant="danger"
            size="sm"
            loading={pending}
            data-testid="deactivate-confirm"
            aria-label={`${DEACTIVATE_CONFIRM}: deactivate ${sub}`}
          >
            {pending ? "Deactivating…" : DEACTIVATE_CONFIRM}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              setArmed(false);
            }}
          >
            Cancel
          </Button>
        </form>
      ) : (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          data-testid="deactivate-button"
          aria-label={`Deactivate ${sub}`}
          onClick={() => {
            setArmed(true);
          }}
        >
          Deactivate
        </Button>
      )}
      {armed && state.status !== "refused" ? (
        <span className="max-w-[34ch] text-sm text-ink-soft">{DEACTIVATE_WARNING}</span>
      ) : null}
      {state.status === "refused" ? (
        <span
          role="alert"
          data-testid="deactivate-problem"
          className={
            DEACTIVATE_TONE[state.code] === "err"
              ? "max-w-[34ch] text-sm text-err-fg"
              : "max-w-[34ch] text-sm text-warn-fg"
          }
        >
          {DEACTIVATE_TEXT[state.code]}
        </span>
      ) : null}
    </div>
  );
}
