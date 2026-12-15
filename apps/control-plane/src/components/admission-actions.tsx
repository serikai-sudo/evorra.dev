"use client";

import { Button } from "@mcpshield/ui/components/button";
import { Field, Textarea } from "@mcpshield/ui/components/field";
import { useActionState, useState, type JSX } from "react";

import {
  manualApproveAction,
  manualDeclineAction,
  runOrchestrateAction,
} from "@/app/(app)/admissions/actions";
import {
  IDLE_MANUAL,
  IDLE_RUN,
  MANUAL_REFUSAL_TEXT,
  PROVISION_FAILURE_TEXT,
  RUN_DEFERRED_TEXT,
  RUN_REFUSAL_TEXT,
  STATUS_LABEL,
  type ManualState,
  type RunState,
} from "@/lib/admissions-view";

/**
 * The buttons of the admissions screen. Rendering one is not permission to press it: every action
 * checks the session and the reviewer list itself, and the writer re-reads the register.
 */

function runResultText(state: RunState): string | undefined {
  switch (state.status) {
    case "idle":
      return undefined;
    case "decided":
      return `Ran. ${STATUS_LABEL[state.outcome]}.`;
    case "deferred":
      return RUN_DEFERRED_TEXT[state.reason];
    case "refused":
      return RUN_REFUSAL_TEXT[state.code];
    case "provisioned":
      return `Ran. Auto-approved and provisioned as ${state.workspaceId}.`;
    case "unprovisioned":
      return PROVISION_FAILURE_TEXT[state.code];
  }
}

/** A refusal or a workspace that did not land is read out at once; the rest is a status. */
function isAlert(state: RunState): boolean {
  return state.status === "refused" || state.status === "unprovisioned";
}

export function RunOrchestrate({
  applicationId,
  disabled = false,
  size = "md",
}: {
  readonly applicationId: string;
  /** The pipeline is not offered for this application; the orchestrator would refuse it. */
  readonly disabled?: boolean;
  readonly size?: "sm" | "md";
}): JSX.Element {
  const [state, action, pending] = useActionState(runOrchestrateAction, IDLE_RUN);
  const text = runResultText(state);
  return (
    <form action={action} className="flex flex-col items-start gap-1.5">
      <input type="hidden" name="applicationId" value={applicationId} />
      <Button
        type="submit"
        variant="primary"
        size={size}
        loading={pending}
        disabled={disabled}
        data-testid="run-orchestrate"
      >
        {pending ? "Running…" : "Re-run orchestrate"}
      </Button>
      {text === undefined ? null : (
        <span
          role={isAlert(state) ? "alert" : "status"}
          data-testid="run-result"
          data-status={state.status}
          className={
            isAlert(state)
              ? "max-w-[44ch] text-sm text-err-fg"
              : "max-w-[44ch] text-sm text-ink-muted"
          }
        >
          {text}
        </span>
      )}
    </form>
  );
}

const MANUAL = {
  manual_approve: {
    action: manualApproveAction,
    label: "Approve",
    confirm: "Confirm approval",
    variant: "primary",
    testid: "manual-approve",
  },
  manual_decline: {
    action: manualDeclineAction,
    label: "Decline",
    confirm: "Confirm decline",
    variant: "danger",
    testid: "manual-decline",
  },
} as const;

/**
 * One manual decision. Two presses: a decision cannot be undone from this screen (there is no
 * transition out of `decided` but provisioning), so a slip must not be enough. The note is required
 * and goes to the operator's log with the decision.
 */
export function ManualDecision({
  applicationId,
  outcome,
}: {
  readonly applicationId: string;
  readonly outcome: "manual_approve" | "manual_decline";
}): JSX.Element {
  const shape = MANUAL[outcome];
  const [state, action, pending] = useActionState<ManualState, FormData>(shape.action, IDLE_MANUAL);
  const [armed, setArmed] = useState(false);

  if (state.status === "done") {
    return (
      <p role="status" data-testid={`${shape.testid}-done`} className="text-sm text-success-fg">
        Recorded: {STATUS_LABEL[state.outcome]}.
      </p>
    );
  }

  return (
    <form action={action} className="flex flex-col gap-3">
      <input type="hidden" name="applicationId" value={applicationId} />
      <Field label="Why" hint="1 to 1024 characters. Written to the operator log." required>
        {(control) => (
          <Textarea
            {...control}
            name="note"
            maxLength={1024}
            rows={3}
            data-testid={`${shape.testid}-note`}
          />
        )}
      </Field>
      <div className="flex flex-wrap items-center gap-2">
        {armed ? (
          <>
            <Button
              // A different key from the arming button: React would otherwise reuse that element,
              // switch its type to submit inside the same click, and the browser's activation
              // behaviour would then submit the form on the first press.
              key="confirm"
              type="submit"
              variant={shape.variant}
              size="sm"
              loading={pending}
              data-testid={`${shape.testid}-confirm`}
            >
              {pending ? "Recording…" : shape.confirm}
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
          </>
        ) : (
          <Button
            key="arm"
            type="button"
            variant="secondary"
            size="sm"
            data-testid={shape.testid}
            onClick={() => {
              setArmed(true);
            }}
          >
            {shape.label}
          </Button>
        )}
      </div>
      {state.status === "refused" ? (
        <span
          role="alert"
          data-testid={`${shape.testid}-problem`}
          className="max-w-[44ch] text-sm text-err-fg"
        >
          {MANUAL_REFUSAL_TEXT[state.code]}
        </span>
      ) : null}
    </form>
  );
}
