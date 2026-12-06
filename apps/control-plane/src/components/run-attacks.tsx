"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { runAttacks, type RunState } from "@/app/(app)/policies/[versionNumber]/attacks/actions";
import { RUN_REFUSAL_TEXT } from "@/lib/attack-theater-view";

/**
 * "Run attacks" / "Re-run attacks": asks the deployment to run the twenty-attack corpus against the
 * live composition and score it.
 *
 * The press takes seconds, so the button says so while it waits rather than leaving the operator
 * guessing. A reviewer never gets this component: the tab does not render it for them, and the
 * action checks the role again on the server. The refusal sentences are the tab's own
 * (`RUN_REFUSAL_TEXT`), so the button and the failed state say the same thing.
 */

const IDLE: RunState = { status: "idle" };

function RunButton({ label }: { readonly label: string }): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" size="sm" loading={pending} data-testid="run-attacks">
      {pending ? "Running the attacks…" : label}
    </Button>
  );
}

export function RunAttacks({ rerun = false }: { readonly rerun?: boolean }): JSX.Element {
  const [state, run] = useActionState(runAttacks, IDLE);
  return (
    <form action={run} className="flex flex-col items-end gap-1.5">
      <RunButton label={rerun ? "Re-run attacks" : "Run attacks"} />
      {state.status === "idle" || state.status === "ran" ? null : (
        <p role="alert" data-testid="run-result" className="text-right text-sm text-err-fg">
          {state.status === "forbidden"
            ? "This session may read the results but not start a run."
            : (RUN_REFUSAL_TEXT[state.code] ?? `The run refused at ${state.code}.`)}
        </p>
      )}
    </form>
  );
}
