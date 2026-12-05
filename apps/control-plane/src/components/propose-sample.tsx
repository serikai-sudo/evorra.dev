"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { proposeSamplePolicy, type ProposeSampleState } from "@/app/(app)/policies/actions";

import { PROPOSE_TEXT } from "./policy-composer";

/**
 * The one press that gives four eyes something to approve.
 *
 * The rule is built into this build, so nothing is typed and no model is needed; the server
 * compiles it, attacks it and records a pending version, then sends the operator to it. A press
 * costs the twenty-attack corpus, which is why the waiting label exists — a silent button for
 * several seconds looks broken.
 *
 * Refusals borrow the composer's sentences, because they are the same outcomes of the same
 * proposer: two wordings for one state would be two stories about one register.
 */

const IDLE: ProposeSampleState = { status: "idle" };

function refusalOf(state: ProposeSampleState): string | undefined {
  switch (state.status) {
    case "idle":
      return undefined;
    case "unlogged":
      // The version is in the register; only its audit entry is missing. Said out loud, because
      // the operator is the one who can report a change that left no trail.
      return "Recorded, but the audit chain did not take the entry. Report this.";
    default:
      return PROPOSE_TEXT[state.status];
  }
}

function ProposeButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <Button
      type="submit"
      variant="secondary"
      size="sm"
      loading={pending}
      data-testid="propose-sample"
    >
      {pending ? "Proposing…" : "Propose built-in sample policy"}
    </Button>
  );
}

export function ProposeSample(): JSX.Element {
  const [state, propose] = useActionState(proposeSamplePolicy, IDLE);
  const refusal = refusalOf(state);
  return (
    <form action={propose} className="flex flex-col items-end gap-1.5">
      <ProposeButton />
      {refusal === undefined ? null : (
        <p
          role="alert"
          data-testid="propose-sample-result"
          className="max-w-[40ch] text-sm text-err-fg"
        >
          {refusal}
        </p>
      )}
    </form>
  );
}
