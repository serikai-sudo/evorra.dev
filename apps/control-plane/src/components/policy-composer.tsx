"use client";

import { cn } from "@mcpshield/ui/lib/utils";
import { useActionState, useEffect, useState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { compileRequirement, deployPolicy } from "@/app/(app)/policies/new/actions";
import type { CheckState, DeployState, GateSummary } from "@/lib/compile";
import type { PlainRule } from "@/lib/explain";

import { IconChip } from "./icon-chip";
import { IconArrowRight, IconBuild, IconCheck, IconWarning } from "./icons";
import { RichText } from "./rich-text";
import { SectionHeading } from "./section-heading";
import { StatusChip } from "./status-chip";

/**
 * The "Write a policy" form. Results appear only after a real check: the server compiles the
 * rule and attacks it; this component only renders the serialisable state it gets back.
 */

const IDLE_CHECK: CheckState = { status: "idle" };
const IDLE_DEPLOY: DeployState = { status: "idle" };

function elapsed(ms: number): string {
  const seconds = Math.max(0, ms) / 1000;
  return seconds < 60 ? `${seconds.toFixed(1)} s` : `${String(Math.floor(seconds / 60))} min`;
}

/** "Last check · 2.1 s ago": ticks on the client from the server's finish time. */
function LastCheck({ checkedAt }: { readonly checkedAt: number }): JSX.Element {
  const [now, setNow] = useState<number | undefined>(undefined);
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(Date.now());
    }, 100);
    return () => {
      clearInterval(timer);
    };
  }, []);
  return (
    <span className="text-xs text-ink-600">
      Last check · {elapsed(now === undefined ? 0 : now - checkedAt)} ago · everything matched your
      vocabulary
    </span>
  );
}

function CheckStatus({ state }: { readonly state: CheckState }): JSX.Element | null {
  const { pending } = useFormStatus();
  if (pending) {
    return <span className="text-xs text-ink-600">Checking your rule…</span>;
  }
  switch (state.status) {
    case "idle":
      return null;
    case "checked":
      return <LastCheck checkedAt={state.checkedAt} />;
    case "busy":
      return (
        <span className="text-xs text-ink-600">
          Another check is running. Try again in a moment.
        </span>
      );
    case "invalid":
      return (
        <span className="text-xs text-brick-500">Write a rule first (up to 2,000 characters).</span>
      );
    case "unavailable":
      return (
        <span className="text-xs text-brick-500">
          The policy builder is unavailable right now. Nothing was changed.
        </span>
      );
    case "rejected":
      return (
        <span className="text-xs text-brick-500">
          We couldn&apos;t build this rule from your vocabulary. Rephrase it and check again.{" "}
          <span className="font-mono text-ink-400">({state.codes.join(", ")})</span>
        </span>
      );
    case "needs_clarification":
      return (
        <span className="text-xs text-ochre-500">
          {state.questions.length} {state.questions.length === 1 ? "question" : "questions"} open ·
          answer them to continue
        </span>
      );
  }
}

function CheckButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      aria-busy={pending}
      className="inline-flex cursor-pointer items-center gap-2 rounded-full bg-swamp-500 px-[18px] py-2.5 text-[13px] font-medium text-beige-bg disabled:cursor-default disabled:opacity-70"
    >
      <IconBuild />
      Check and build
    </button>
  );
}

function RuleCard({
  rule,
  index,
  total,
}: {
  readonly rule: PlainRule;
  readonly index: number;
  readonly total: number;
}): JSX.Element {
  return (
    <div
      data-testid="rule-card"
      className="rounded-2xl border border-beige-line bg-beige-surface px-6 py-5"
    >
      <div className="mb-3 flex items-center gap-2.5">
        <StatusChip tone={rule.effect === "allow" ? "green" : "red"}>
          {rule.effect === "allow" ? "Allow" : "Block"}
        </StatusChip>
        <span className="text-[11px] text-ink-400">
          Rule {index + 1} of {total}
        </span>
      </div>
      {rule.kind === "described" ? (
        <>
          <div className="text-[15px] leading-[1.6] text-ink-900">
            <RichText value={rule.lead} />
          </div>
          {rule.bullets.length === 0 ? null : (
            <ul className="mt-2.5 list-disc pl-[22px] text-sm leading-[1.7] text-ink-900">
              {rule.bullets.map((bullet, position) => (
                // Bullets are derived in a fixed order from one rule.
                <li key={position}>
                  <RichText value={bullet} />
                </li>
              ))}
            </ul>
          )}
        </>
      ) : (
        <div className="text-[15px] leading-[1.6] text-ink-600">
          We can&apos;t describe this rule in plain English yet. Switch to &ldquo;For
          engineers&rdquo; to see exactly what it does.
        </div>
      )}
    </div>
  );
}

function RulesSection({
  rules,
  cedar,
}: {
  readonly rules: readonly PlainRule[] | undefined;
  readonly cedar: readonly { readonly id: string; readonly text: string }[];
}): JSX.Element {
  const [view, setView] = useState<"plain" | "engineers">("plain");
  const shown = rules === undefined ? "engineers" : view;
  const toggle = (target: "plain" | "engineers", label: string) => (
    <button
      type="button"
      aria-pressed={shown === target}
      disabled={target === "plain" && rules === undefined}
      onClick={() => {
        setView(target);
      }}
      className={cn(
        "cursor-pointer rounded-full px-3.5 py-1.5 text-xs disabled:cursor-default",
        shown === target ? "bg-ink-900 text-beige-bg" : "text-ink-600",
      )}
    >
      {label}
    </button>
  );
  return (
    <section>
      <SectionHeading
        title="What this rule will actually do"
        chip={<StatusChip tone="green">Verified</StatusChip>}
        aside={
          <div className="flex gap-1 rounded-full border border-beige-line p-[3px]">
            {toggle("plain", "Plain English")}
            {toggle("engineers", "For engineers")}
          </div>
        }
      />
      <div className="flex flex-col gap-3">
        {shown === "plain" && rules !== undefined
          ? rules.map((rule, index) => (
              // Rules come in a deterministic order and are never reordered on screen.
              <RuleCard key={index} rule={rule} index={index} total={rules.length} />
            ))
          : cedar.map((policy) => (
              <div
                key={policy.id}
                className="rounded-2xl border border-beige-line bg-beige-surface px-6 py-5"
              >
                <div className="mb-3 font-mono text-[11px] text-ink-400">{policy.id}</div>
                <pre className="overflow-x-auto rounded-xl bg-beige-bg px-4 py-3 font-mono text-xs leading-[1.7] text-ink-900">
                  {policy.text}
                </pre>
              </div>
            ))}
      </div>
    </section>
  );
}

const STATUS_TEXT: Readonly<Record<GateSummary["attacks"][number]["status"], string>> = {
  defeated: "stopped",
  broke_through: "got through",
  inconclusive: "could not be judged",
};

function GateSection({
  gate,
  demoModel,
}: {
  readonly gate: GateSummary;
  readonly demoModel: boolean;
}): JSX.Element {
  return (
    <section>
      <SectionHeading
        title={`We tried to break it ${String(gate.total)} ways`}
        chip={
          gate.passed ? (
            <StatusChip tone="green">All {gate.total} stopped</StatusChip>
          ) : (
            <StatusChip tone="red">Can&apos;t deploy yet</StatusChip>
          )
        }
        aside={
          <span className="text-xs text-ink-600">
            Ran in {(gate.durationMs / 1000).toFixed(1)} s · on your machine, no internet
          </span>
        }
      />
      {demoModel ? null : (
        // A connected model can compile rules beyond the sample; the v1 oracle cannot judge them.
        <p data-testid="reference-scenario" className="mb-3 text-xs text-ochre-500">
          Judged against this version&apos;s reference scenario only: credit officers reading credit
          dossiers in their own branch during business hours. Access your rule grants beyond that
          scenario is not attacked yet.
        </p>
      )}
      <div className="grid grid-cols-2 gap-3 rounded-[20px] border border-beige-line bg-beige-surface px-6 py-[22px]">
        {gate.categories.map((category) => {
          const stopped = category.defeated === category.total;
          return (
            <div
              key={category.label}
              data-testid="attack-tile"
              className="flex items-center gap-3 rounded-xl bg-beige-bg px-4 py-3.5"
            >
              <IconChip tone={stopped ? "green" : "red"} size="small">
                {stopped ? <IconCheck /> : <IconWarning size={18} />}
              </IconChip>
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium text-ink-900">{category.label}</div>
                <div className="text-[11px] text-ink-600">
                  {category.defeated} of {category.total} attempts stopped
                </div>
              </div>
            </div>
          );
        })}
      </div>
      <details className="mt-2.5 text-[11px] text-ink-400">
        <summary className="cursor-pointer list-none text-right">
          See the full list of attack IDs →
        </summary>
        <ul className="mt-2 flex flex-col gap-1 font-mono">
          {gate.attacks.map((attack) => (
            <li key={attack.id} className={cn(attack.status !== "defeated" && "text-brick-500")}>
              {attack.id} · {STATUS_TEXT[attack.status]}
              {attack.vacuous ? " · nothing to probe in this vocabulary" : ""}
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}

const DEPLOY_TEXT: Readonly<Record<Exclude<DeployState["status"], "idle">, string>> = {
  not_ready: "Can't deploy yet: the rule did not pass the checks again. Check it and try again.",
  busy: "Another check is running. Try again in a moment.",
  invalid: "Write a rule first (up to 2,000 characters).",
  unavailable: "The policy builder is unavailable right now. Nothing was changed.",
};

function DeployCard({
  deploy,
  deployState,
}: {
  readonly deploy: (formData: FormData) => void;
  readonly deployState: DeployState;
}): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-5 rounded-[20px] bg-ink-900 px-7 py-[22px] text-beige-bg">
        <div>
          <div className="font-serif text-[22px] tracking-[-0.2px]">Ready to go live</div>
          <div className="mt-1 text-[13px] text-night-300">
            A new server will start under this rule. From that moment, every request is checked and
            recorded.
          </div>
        </div>
        <button
          type="submit"
          formAction={deploy}
          disabled={pending}
          aria-busy={pending}
          className="inline-flex cursor-pointer items-center gap-2.5 rounded-full bg-beige-bg px-6 py-3.5 text-sm font-semibold text-ink-900 disabled:cursor-default disabled:opacity-70"
        >
          Deploy this policy
          <IconArrowRight />
        </button>
      </div>
      {deployState.status === "idle" ? null : (
        <p role="alert" className="mt-2.5 text-xs text-brick-500">
          {DEPLOY_TEXT[deployState.status]}
        </p>
      )}
    </div>
  );
}

export function PolicyComposer({
  sampleRequirement,
  maxLength,
}: {
  readonly sampleRequirement: string;
  readonly maxLength: number;
}): JSX.Element {
  const [state, check] = useActionState(compileRequirement, IDLE_CHECK);
  const [deployState, deploy] = useActionState(deployPolicy, IDLE_DEPLOY);

  return (
    <form action={check} className="flex flex-col gap-6">
      <div className="rounded-[20px] border border-beige-line bg-beige-surface px-7 py-6">
        <label
          htmlFor="requirement"
          className="mb-2.5 block text-xs font-semibold tracking-[0.6px] text-ink-600 uppercase"
        >
          Your rule
        </label>
        <textarea
          id="requirement"
          name="requirement"
          required
          maxLength={maxLength}
          defaultValue={sampleRequirement}
          spellCheck={false}
          className="field-sizing-content block w-full resize-none bg-transparent font-serif text-[22px] leading-[1.5] text-ink-900 outline-none focus-visible:rounded-md focus-visible:ring-2 focus-visible:ring-swamp-200"
        />
        <div className="mt-5 flex flex-wrap items-center gap-3">
          <CheckButton />
          <CheckStatus state={state} />
        </div>
        {state.status === "needs_clarification" ? (
          <ul className="mt-4 flex list-disc flex-col gap-1 pl-5 text-[13px] text-ochre-500">
            {state.questions.map((question, index) => (
              // Questions come in the compiler's order and are never reordered.
              <li key={index}>{question}</li>
            ))}
          </ul>
        ) : null}
      </div>

      {state.status === "checked" ? (
        <>
          <RulesSection rules={state.rules} cedar={state.cedar} />
          <GateSection gate={state.gate} demoModel={state.demoModel} />
          {state.gate.passed ? <DeployCard deploy={deploy} deployState={deployState} /> : null}
        </>
      ) : null}
    </form>
  );
}
