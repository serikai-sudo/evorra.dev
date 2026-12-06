"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { buildPassport, type BuildState } from "@/app/(app)/evidence/[id]/actions";

/**
 * "Build the report": asks the deployment to produce and sign a fresh Evidence Passport.
 *
 * The press takes seconds, because the build runs the real twenty-attack corpus against the running
 * composition, so the button says so while it waits rather than leaving the operator guessing. A
 * reviewer never gets this component: the screen does not render it for them, and the action checks
 * the role again on the server.
 */

const IDLE: BuildState = { status: "idle" };

const REFUSAL: Readonly<Record<string, string>> = {
  unavailable: "There is no running endpoint to describe.",
  gate_failed: "The attacks found a way through, so there is nothing to sign.",
};

function BuildButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" size="sm" loading={pending} data-testid="build-passport">
      {pending ? "Running the attacks…" : "Build the report"}
    </Button>
  );
}

export function PassportBuild(): JSX.Element {
  const [state, build] = useActionState(buildPassport, IDLE);
  return (
    <form action={build} className="flex flex-col items-end gap-1.5">
      <BuildButton />
      {state.status === "idle" || state.status === "built" ? null : (
        <p role="alert" data-testid="build-result" className="text-right text-sm text-err-fg">
          {state.status === "forbidden"
            ? "This session may read the report but not produce one."
            : // The code names the step that refused; the sentence is for the ones worth a word.
              (REFUSAL[state.code] ?? `The build refused at ${state.code}.`)}
        </p>
      )}
    </form>
  );
}
