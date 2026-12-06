"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, type JSX } from "react";

import { revokeInviteAction } from "@/app/(app)/team/actions";
import { REVOKE_TEXT, REVOKE_TONE, type RevokeState } from "@/lib/team-view";

/**
 * Withdrawing one invitation.
 *
 * One form per row, each with its own state, so a refusal appears beside the invitation it is
 * about rather than at the top of a list of several. The id travels in a hidden field and the
 * writer refuses anything that is not an id it could have minted; the action checks the role
 * again, because this component being rendered is not a check.
 */

const IDLE: RevokeState = { status: "idle" };

export function RevokeInvite({ inviteId }: { readonly inviteId: string }): JSX.Element {
  const [state, action, pending] = useActionState(revokeInviteAction, IDLE);
  return (
    <form action={action} className="flex flex-col items-start gap-1.5">
      <input type="hidden" name="inviteId" value={inviteId} />
      <Button
        type="submit"
        variant="danger"
        size="sm"
        loading={pending}
        data-testid="revoke-button"
      >
        {pending ? "Withdrawing…" : "Withdraw"}
      </Button>
      {state.status === "refused" ? (
        <span
          role="alert"
          data-testid="revoke-problem"
          className={
            REVOKE_TONE[state.code] === "err"
              ? "max-w-[34ch] text-sm text-err-fg"
              : "max-w-[34ch] text-sm text-warn-fg"
          }
        >
          {REVOKE_TEXT[state.code]}
        </span>
      ) : null}
    </form>
  );
}
