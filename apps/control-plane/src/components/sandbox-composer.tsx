"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import { Button } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { Label, Textarea } from "@mcpshield/ui/components/field";
import { useActionState, useState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { analyzePolicy, type AnalyzeState } from "@/app/(app)/policies/sandbox/actions";

/**
 * "Describe a policy, then analyze it": the one place on this screen that asks the deployment to do
 * something, and it still records nothing.
 *
 * The outcome sentences are here rather than on the server because they are copy, not data: the
 * action answers with codes and questions, and this is where they become English. The compiler's
 * messages never reach a screen — a message quotes the rule and the vocabulary back.
 */

const IDLE: AnalyzeState = { status: "idle" };

const REASON: Readonly<Record<string, string>> = {
  model_not_configured:
    "No language model is connected to this deployment, so a rule you write cannot be compiled here. The example below still shows every stage.",
  model_misconfigured:
    "The language-model settings on this deployment are not valid, so nothing was compiled.",
};

function AnalyzeButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" loading={pending} data-testid="analyze-button">
      {pending ? "Compiling the rule…" : "Analyze"}
    </Button>
  );
}

function Outcome({ state }: { readonly state: AnalyzeState }): JSX.Element | null {
  switch (state.status) {
    case "idle":
      return null;
    case "forbidden":
      return (
        <Alert tone="err" className="mt-4" data-testid="analyze-result">
          Sign in again and retry: this session was not recognised.
        </Alert>
      );
    case "invalid":
      return (
        <Alert tone="warn" className="mt-4" data-testid="analyze-result">
          Write a rule first, in up to 2,000 characters.
        </Alert>
      );
    case "busy":
      return (
        <Alert tone="warn" className="mt-4" data-testid="analyze-result">
          Another rule is being compiled in this process. Try again in a moment.
        </Alert>
      );
    case "unavailable":
      return (
        <Alert tone="err" className="mt-4" data-testid="analyze-result">
          {REASON[state.reason] ?? "This deployment cannot compile a rule right now."}
        </Alert>
      );
    case "declined":
      return (
        <Alert tone="warn" className="mt-4" data-testid="analyze-result">
          {state.decline.code === "needs_clarification" ? (
            <>
              The compiler needs more detail before it can build this rule.
              <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-5">
                {(state.decline.questions ?? []).map((question, index) => (
                  // The compiler's order, never reordered.
                  <li key={index}>{question}</li>
                ))}
              </ul>
            </>
          ) : state.decline.code === "model_failure" ? (
            "The model did not answer. Try again."
          ) : (
            <>
              This rule could not be built from the vocabulary on the right. Rephrase it and try
              again.{" "}
              <span className="font-mono text-sm">
                ({(state.decline.codes ?? []).join(", ")})
              </span>
            </>
          )}
        </Alert>
      );
  }
}

export function SandboxComposer({
  requirement,
  maxLength,
  vocabulary,
}: {
  /** The rule the screen is showing, so the box starts from what is on the page. */
  readonly requirement: string;
  readonly maxLength: number;
  /** Rendered on the server; shown beside the box because you consult it while writing. */
  readonly vocabulary: JSX.Element;
}): JSX.Element {
  const [state, analyze] = useActionState(analyzePolicy, IDLE);
  const [unchanged, setUnchanged] = useState(true);

  return (
    <form
      action={analyze}
      className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)]"
      data-testid="sandbox-composer"
    >
      <div className="flex min-w-0 flex-col gap-6">
        <Card>
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-3">
            <Label htmlFor="requirement" className="text-label font-semibold uppercase">
              Describe a policy
            </Label>
            {unchanged ? (
              <SourceBadge
                source="sample"
                note="The rule this screen is showing. Edit it, or replace it with your own."
              />
            ) : null}
          </div>
          <Textarea
            bare
            id="requirement"
            name="requirement"
            required
            maxLength={maxLength}
            defaultValue={requirement}
            spellCheck={false}
            onChange={(event) => {
              setUnchanged(event.currentTarget.value === requirement);
            }}
            className="font-display text-h3 font-normal text-ink-strong"
          />
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <AnalyzeButton />
            <span className="text-sm text-ink-muted">
              Compiled, lowered, attacked and scored. Nothing is proposed or recorded.
            </span>
          </div>
          <Outcome state={state} />
        </Card>
      </div>
      {vocabulary}
    </form>
  );
}
