"use client";

import { Button } from "@mcpshield/ui/components/button";
import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { computeStage, type StageState } from "@/app/(app)/policies/sandbox/actions";
import type { StageName } from "@/lib/sandbox";

/**
 * The button that pays for one stage of the sandbox pipeline.
 *
 * Nothing runs on view: the corpus, the prover and the passport each cost real CPU, so a visitor
 * asks for them one at a time and the process serves one at a time. The waiting label is the point
 * of the component — a press takes seconds and a silent button looks broken.
 */

const IDLE: StageState = { status: "idle" };

const LABEL: Readonly<Record<StageName, { readonly idle: string; readonly busy: string }>> = {
  attacks: { idle: "Run the attacks", busy: "Running the attacks…" },
  proof: { idle: "Prove the properties", busy: "Proving…" },
  coverage: { idle: "Map the domains", busy: "Mapping…" },
  passport: { idle: "Build the passport", busy: "Building…" },
};

const REFUSAL: Readonly<Record<string, string>> = {
  busy: "Another stage is running in this process. Try again in a moment.",
  expired: "This policy is no longer held by this process. Analyze it again.",
  score_failed: "The run finished but could not be scored.",
  proof_failed: "The prover refused this policy.",
  coverage_failed: "The coverage map refused this policy.",
  passport_failed: "The passport could not be assembled.",
};

function refusalOf(state: StageState): string | undefined {
  switch (state.status) {
    case "idle":
      return undefined;
    case "forbidden":
      return "Sign in again and retry: this session was not recognised.";
    case "invalid":
      return "That request did not name a stage and a policy.";
    case "outcome":
      switch (state.outcome.kind) {
        case "done":
          return undefined;
        case "busy":
          return REFUSAL["busy"];
        case "expired":
          return REFUSAL["expired"];
        case "failed":
          return REFUSAL[state.outcome.code] ?? "That stage refused.";
      }
  }
}

function StageButton({ stage }: { readonly stage: StageName }): JSX.Element {
  const { pending } = useFormStatus();
  const label = LABEL[stage];
  return (
    <Button type="submit" size="sm" loading={pending} data-testid={`run-${stage}`}>
      {pending ? label.busy : label.idle}
    </Button>
  );
}

export function StageRun({
  stage,
  policy,
}: {
  readonly stage: StageName;
  /** The IR address the stage is for: `ir-<32 hex>`. */
  readonly policy: string;
}): JSX.Element {
  const [state, run] = useActionState(computeStage, IDLE);
  const refusal = refusalOf(state);
  return (
    <form action={run} className="flex flex-col items-start gap-1.5">
      <input type="hidden" name="stage" value={stage} />
      <input type="hidden" name="policy" value={policy} />
      <StageButton stage={stage} />
      {refusal === undefined ? null : (
        <p role="alert" data-testid={`run-${stage}-result`} className="text-sm text-err-fg">
          {refusal}
        </p>
      )}
    </form>
  );
}
