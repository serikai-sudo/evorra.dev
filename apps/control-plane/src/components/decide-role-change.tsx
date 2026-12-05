"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, useState, type JSX } from "react";

import { approveRoleChangeAction, cancelRoleChangeAction } from "@/app/(app)/team/actions";
import {
  APPROVE_ROLE_TEXT,
  APPROVE_ROLE_TONE,
  CANCEL_ROLE_TEXT,
  CANCEL_ROLE_TONE,
  PROPOSAL_BLOCK_TEXT,
  type ApproveRoleState,
  type CancelRoleState,
  type ProposalView,
} from "@/lib/team-view";

/**
 * Deciding one pending proposal: approve it, or withdraw it.
 *
 * **Approve is absent, not disabled, for the admin who proposed it and for the person it is
 * about.** A disabled button still says a screen will let you press it when conditions change; an
 * absent one says who the second pair of eyes has to be. The reason is printed in its place, so an
 * admin reading a proposal about themselves learns why rather than hunting for the control.
 *
 * Approve is armed in two presses. One mis-click would grant or take away administration of the
 * deployment, and there is no `operator_reactivated`-style undo for a role either — the way back
 * is another proposal and another second admin. The confirm guards against a slip and nothing
 * more: the boundary is the action's own role check, the register's re-read under the chain lock
 * and the four-eyes CHECK.
 *
 * The proposal's id travels in a hidden field only to say *which*; who is acting comes from the
 * session the action verifies.
 */

const IDLE_APPROVE: ApproveRoleState = { status: "idle" };
const IDLE_CANCEL: CancelRoleState = { status: "idle" };

export function DecideRoleChange({ proposal }: { readonly proposal: ProposalView }): JSX.Element {
  const [approveState, approve, approving] = useActionState(approveRoleChangeAction, IDLE_APPROVE);
  const [cancelState, cancel, cancelling] = useActionState(cancelRoleChangeAction, IDLE_CANCEL);
  const [armed, setArmed] = useState(false);

  return (
    <div className="flex flex-col items-start gap-1.5">
      <div className="flex flex-wrap items-center gap-2">
        {proposal.mayApprove ? (
          armed ? (
            <form action={approve} className="flex flex-wrap items-center gap-2">
              <input type="hidden" name="proposalId" value={proposal.id} />
              <Button
                type="submit"
                size="sm"
                loading={approving}
                data-testid="approve-role-confirm"
                aria-label={`Confirm: approve the role change for ${proposal.subjectSub}`}
              >
                {approving ? "Approving…" : "Confirm"}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setArmed(false);
                }}
              >
                Back
              </Button>
            </form>
          ) : (
            <Button
              type="button"
              size="sm"
              data-testid="approve-role-button"
              aria-label={`Approve the role change for ${proposal.subjectSub}`}
              onClick={() => {
                setArmed(true);
              }}
            >
              Approve
            </Button>
          )
        ) : (
          // Said rather than left as a missing button: who the second pair of eyes must be is the
          // subject of this panel, and an admin should learn it here.
          <span data-testid="proposal-blocked" className="text-sm text-ink-soft">
            {proposal.blockedReason === undefined
              ? "—"
              : PROPOSAL_BLOCK_TEXT[proposal.blockedReason]}
          </span>
        )}

        {proposal.mayCancel ? (
          <form action={cancel}>
            <input type="hidden" name="proposalId" value={proposal.id} />
            <Button
              type="submit"
              variant="secondary"
              size="sm"
              loading={cancelling}
              data-testid="cancel-role-button"
              aria-label={`Withdraw the role change for ${proposal.subjectSub}`}
            >
              {cancelling ? "Withdrawing…" : "Withdraw"}
            </Button>
          </form>
        ) : null}
      </div>

      {approveState.status === "refused" ? (
        <span
          role="alert"
          data-testid="approve-role-problem"
          className={
            APPROVE_ROLE_TONE[approveState.code] === "err"
              ? "max-w-[46ch] text-sm text-err-fg"
              : "max-w-[46ch] text-sm text-warn-fg"
          }
        >
          {APPROVE_ROLE_TEXT[approveState.code]}
        </span>
      ) : null}
      {cancelState.status === "refused" ? (
        <span
          role="alert"
          data-testid="cancel-role-problem"
          className={
            CANCEL_ROLE_TONE[cancelState.code] === "err"
              ? "max-w-[46ch] text-sm text-err-fg"
              : "max-w-[46ch] text-sm text-warn-fg"
          }
        >
          {CANCEL_ROLE_TEXT[cancelState.code]}
        </span>
      ) : null}
    </div>
  );
}
