"use client";

import { Alert } from "@mcpshield/ui/components/alert";
import { Badge, SourceBadge } from "@mcpshield/ui/components/badge";
import { Button } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { Label, Textarea } from "@mcpshield/ui/components/field";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { TabPanel, Tabs } from "@mcpshield/ui/components/tabs";
import { cn } from "@mcpshield/ui/lib/utils";
import { useActionState, useEffect, useState, type JSX, type ReactNode } from "react";
import { useFormStatus } from "react-dom";

import {
  compileRequirement,
  proposePolicy,
  type ProposeState,
} from "@/app/(app)/policies/new/actions";
import type { CheckState, GateSummary } from "@/lib/compile";
import type { PlainRule } from "@/lib/explain";

import { IconArrowRight, IconBuild, IconCheck, IconWarning } from "./icons";
import { RichText } from "./rich-text";

/**
 * The "Write a policy" screen: the rule and the action on the left, what the attacks found on
 * the right.
 *
 * Results appear only after a real check. The server compiles the rule, lowers it, verifies the
 * layers agree and runs the attack corpus; this component renders the serialisable state it gets
 * back and decides nothing of its own. The propose button is a second action on the same form, so
 * the text the register receives is the text in the box.
 */

const IDLE_CHECK: CheckState = { status: "idle" };
const IDLE_PROPOSE: ProposeState = { status: "idle" };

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
    <span className="text-sm text-ink-muted">
      Last check · {elapsed(now === undefined ? 0 : now - checkedAt)} ago
    </span>
  );
}

function CheckStatus({ state }: { readonly state: CheckState }): JSX.Element | null {
  const { pending } = useFormStatus();
  if (pending) {
    return <span className="text-sm text-ink-muted">Working on your rule…</span>;
  }
  switch (state.status) {
    case "idle":
      return null;
    case "checked":
      return <LastCheck checkedAt={state.checkedAt} />;
    case "busy":
      return (
        <span className="text-sm text-ink-muted">
          Another check is running. Try again in a moment.
        </span>
      );
    case "invalid":
      return (
        <span className="text-sm text-err-fg">Write a rule first (up to 2,000 characters).</span>
      );
    case "unavailable":
      return (
        <span className="text-sm text-err-fg">
          The policy builder is unavailable right now. Nothing was changed.
        </span>
      );
    case "rejected":
      return (
        <span className="text-sm text-err-fg">
          We couldn&apos;t build this rule from your vocabulary. Rephrase it and check again.{" "}
          <span className="font-mono text-ink-soft">({state.codes.join(", ")})</span>
        </span>
      );
    case "needs_clarification":
      return (
        <span className="text-sm text-warn-fg">
          {state.questions.length} {state.questions.length === 1 ? "question" : "questions"} open ·
          answer them to continue
        </span>
      );
  }
}

function CheckButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" loading={pending} data-testid="check-button" leading={<IconBuild />}>
      Check and build
    </Button>
  );
}

/**
 * The stages of a check, named as they are reached.
 *
 * No percentage and no bar. A run takes around a minute, nothing in the pipeline reports its own
 * progress, and a bar moving at a rate this component invented would be the one thing on the
 * screen that is made up.
 */
const STAGES: readonly string[] = [
  "Compile the rule into a strict access check",
  "Lower it to policy, database, network and data flow",
  "Verify the four layers agree with each other",
  "Run the attack corpus against the result",
];

function Stages(): JSX.Element {
  return (
    <ol className="mt-5 flex flex-col gap-2 border-t border-line-soft pt-4 text-sm text-ink-muted">
      {STAGES.map((stage, index) => (
        <li key={stage} className="flex items-baseline gap-2.5">
          <span className="font-mono text-sm text-ink-dim">{index + 1}</span>
          {stage}
        </li>
      ))}
    </ol>
  );
}

function SectionTitle({
  title,
  chip,
  aside,
}: {
  readonly title: string;
  readonly chip?: ReactNode;
  readonly aside?: ReactNode;
}): JSX.Element {
  return (
    <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="font-display text-h3 font-bold text-ink-strong">{title}</h2>
        {chip}
      </div>
      {aside}
    </div>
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
  // The test id sits on a wrapper so `Card` keeps the one prop surface every screen uses.
  return (
    <div data-testid="rule-card">
      <Card>
        <div className="mb-3 flex items-center gap-2.5">
          <StatusPill tone={rule.effect === "allow" ? "ok" : "err"}>
            {rule.effect === "allow" ? "Allow" : "Block"}
          </StatusPill>
          <span className="text-sm text-ink-soft">
            Rule {index + 1} of {total}
          </span>
        </div>
        {rule.kind === "described" ? (
          <>
            <div className="text-body-lg text-ink-strong">
              <RichText value={rule.lead} />
            </div>
            {rule.bullets.length === 0 ? null : (
              <ul className="mt-2.5 list-disc pl-[22px] text-body text-ink-strong">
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
          <div className="text-body-lg text-ink-muted">
            We can&apos;t describe this rule in plain English yet. Switch to &ldquo;For
            engineers&rdquo; to see exactly what it does.
          </div>
        )}
      </Card>
    </div>
  );
}

type RulesView = "plain" | "engineers";

const RULES_TABS = "rules-view";

function RulesSection({
  rules,
  cedar,
}: {
  readonly rules: readonly PlainRule[] | undefined;
  readonly cedar: readonly { readonly id: string; readonly text: string }[];
}): JSX.Element {
  const [view, setView] = useState<RulesView>("plain");
  const shown: RulesView = rules === undefined ? "engineers" : view;
  return (
    <section>
      <SectionTitle
        title="What this rule will do"
        aside={
          <Tabs
            id={RULES_TABS}
            label="How to read the rules"
            size="sm"
            value={shown}
            onChange={setView}
            items={[
              { key: "plain", label: "Plain English", disabled: rules === undefined },
              { key: "engineers", label: "For engineers" },
            ]}
          />
        }
      />
      <TabPanel tabsId={RULES_TABS} tabKey="plain" active={shown === "plain"}>
        <div className="flex flex-col gap-3">
          {(rules ?? []).map((rule, index) => (
            // Rules come in a deterministic order and are never reordered on screen.
            <RuleCard key={index} rule={rule} index={index} total={rules?.length ?? 0} />
          ))}
        </div>
      </TabPanel>
      <TabPanel tabsId={RULES_TABS} tabKey="engineers" active={shown === "engineers"}>
        <div className="flex flex-col gap-3">
          {cedar.map((policy) => (
            <Card key={policy.id}>
              <MonoLabel>{policy.id}</MonoLabel>
              <pre className="mt-3 overflow-x-auto rounded-xl bg-surface-2 px-4 py-3 font-mono text-sm leading-6 text-ink-strong">
                {policy.text}
              </pre>
            </Card>
          ))}
        </div>
      </TabPanel>
    </section>
  );
}

const STATUS_TEXT: Readonly<Record<GateSummary["attacks"][number]["status"], string>> = {
  defeated: "stopped",
  broke_through: "got through",
  inconclusive: "could not be judged",
};

/**
 * A verdict on a cosmos panel: the one pill geometry (`Badge`), recoloured for the dark surface.
 * `StatusPill` carries page tints and would not read here.
 */
function SlabChip({
  tone,
  children,
}: {
  readonly tone: "ok" | "err";
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <Badge
      className={cn(
        "shrink-0 border bg-transparent uppercase ring-0",
        tone === "ok"
          ? "border-cosmos-ok/40 text-cosmos-ok"
          : "border-cosmos-err/40 text-cosmos-err",
      )}
    >
      {children}
    </Badge>
  );
}

function GateSection({
  gate,
  demoModel,
}: {
  readonly gate: GateSummary;
  readonly demoModel: boolean;
}): JSX.Element {
  return (
    <section>
      <SectionTitle
        title={`We tried to break it ${String(gate.total)} ways`}
        chip={
          gate.passed ? (
            <StatusPill tone="ok">All {gate.total} stopped</StatusPill>
          ) : (
            <StatusPill tone="err">Can&apos;t propose yet</StatusPill>
          )
        }
      />
      {demoModel ? null : (
        // A connected model can compile rules beyond the sample; the v1 oracle cannot judge them.
        <p data-testid="reference-scenario" className="mb-3 text-sm text-warn-fg">
          Judged against this version&apos;s reference scenario only: credit officers reading credit
          dossiers in their own branch during business hours. Access your rule grants beyond that
          scenario is not attacked yet.
        </p>
      )}
      <CosmosPanel className="p-5 sm:p-6">
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="font-display text-h1 font-bold">
              {gate.defeated}
              <span className="text-cosmos-text-muted">/{gate.total}</span>
            </span>
            <SlabChip tone={gate.passed ? "ok" : "err"}>
              {gate.passed ? "corpus defeated" : "break-through"}
            </SlabChip>
          </div>
          <span className="font-mono text-sm text-cosmos-text-muted">
            {(gate.durationMs / 1000).toFixed(1)}s · in this process · no network
          </span>
        </div>

        <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
          {gate.categories.map((category) => {
            const stopped = category.defeated === category.total;
            return (
              <div
                key={category.label}
                data-testid="attack-tile"
                className="flex items-center gap-3 rounded-xl border border-cosmos-line bg-cosmos-star/10 px-4 py-3"
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-[10px] border",
                    stopped
                      ? "border-cosmos-ok/35 text-cosmos-ok"
                      : "border-cosmos-err/35 text-cosmos-err",
                  )}
                >
                  {stopped ? <IconCheck /> : <IconWarning size={18} />}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium">{category.label}</div>
                  <div className="text-sm text-cosmos-text-muted">
                    {category.defeated} of {category.total} stopped
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        <details className="mt-4 text-sm text-cosmos-text-muted">
          <summary className="cursor-pointer list-none rounded focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cosmos-star">
            Every attack by id
          </summary>
          <ul className="mt-2.5 flex flex-col gap-1 font-mono">
            {gate.attacks.map((attack) => (
              <li
                key={attack.id}
                className={cn(attack.status !== "defeated" ? "text-cosmos-err" : undefined)}
              >
                {attack.id} · {STATUS_TEXT[attack.status]}
                {attack.vacuous ? " · nothing to probe in this vocabulary" : ""}
              </li>
            ))}
          </ul>
        </details>
      </CosmosPanel>
    </section>
  );
}

/**
 * One line per outcome, and each says only what the server knows.
 *
 * `unavailable` is for the cases where nothing was attempted, `rejected` for a row the register
 * refused outright, and `unconfirmed` for a write that never answered: there the honest line sends
 * the operator to look at the list, because telling them nothing was recorded is how the same rule
 * ends up in the register twice.
 */
const PROPOSE_TEXT: Readonly<Record<Exclude<ProposeState["status"], "idle" | "unlogged">, string>> =
  {
    // Reached by a session that expired between loading this screen and pressing, by one whose
    // role may read but not write, and by a cookie that could not be read at all. The line is true
    // of all three, and claims to know the role in none of them.
    forbidden: "This session may not change the register. Sign in again and retry.",
    not_ready: "Nothing was recorded: the rule did not pass the checks on this run.",
    busy: "Another check is running. Try again in a moment.",
    invalid: "Write a rule first (up to 2,000 characters).",
    rejected: "The register refused this version. Nothing was recorded.",
    unavailable: "Nothing was recorded. Try again in a moment.",
    unconfirmed:
      "The register did not confirm this version. Open the list before pressing again: it may be there.",
  };

/**
 * Proposing is not deploying, and the card says so.
 *
 * The author of a version is the operator pressing this, and the schema refuses an approver who
 * is also the author, so what lands in the register is a pending version with no signature. The
 * live server keeps serving the policy it already has until a second operator signs this one off.
 */
function ProposeCard({
  propose,
  state,
}: {
  readonly propose: (formData: FormData) => void;
  readonly state: ProposeState;
}): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <div>
      <Card>
        <h2 className="font-display text-h3 font-bold text-ink-strong">Ready to propose</h2>
        <p className="mt-1.5 max-w-[56ch] text-body text-ink-muted">
          This records the rule as a pending version of your bank&apos;s policy register and writes
          one entry in the audit chain. It does not go live: a second operator has to approve it,
          and nobody may approve their own.
        </p>
        <Button
          type="submit"
          formAction={propose}
          loading={pending}
          data-testid="propose-button"
          className="mt-4"
          trailing={<IconArrowRight />}
        >
          {/* The press compiles and attacks the rule again, so it takes as long as a check. */}
          {pending ? "Checking it again…" : "Propose this policy"}
        </Button>
      </Card>
      {state.status === "idle" ? null : (
        <Alert tone="err" data-testid="propose-result" className="mt-2.5">
          {state.status === "unlogged"
            ? `Version #${String(state.versionNumber)} is in the register and the audit chain did not confirm an entry for it. Report this and read the trail: a change to the register with no entry is exactly what the trail exists to prevent.`
            : PROPOSE_TEXT[state.status]}
        </Alert>
      )}
    </div>
  );
}

export function PolicyComposer({
  sampleRequirement,
  maxLength,
  vocabulary,
}: {
  readonly sampleRequirement: string;
  readonly maxLength: number;
  /** Rendered on the server; shown beside the box because you consult it while writing. */
  readonly vocabulary: ReactNode;
}): JSX.Element {
  const [state, check] = useActionState(compileRequirement, IDLE_CHECK);
  const [proposeState, propose] = useActionState(proposePolicy, IDLE_PROPOSE);
  // Whether the box still holds the prepared example. The badge says "Sample" only while it does;
  // the moment the operator types, the rule is theirs and the badge goes.
  const [isSample, setIsSample] = useState(true);
  const checked = state.status === "checked";

  return (
    <form action={check} className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)]">
      <div className="flex min-w-0 flex-col gap-6">
        <Card>
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-3">
            <Label htmlFor="requirement" className="text-label font-semibold uppercase">
              Your rule
            </Label>
            {isSample ? (
              <SourceBadge
                source="sample"
                note="A prepared example of a rule. Edit it, or replace it with your own."
              />
            ) : null}
          </div>
          <Textarea
            bare
            id="requirement"
            name="requirement"
            required
            maxLength={maxLength}
            defaultValue={sampleRequirement}
            spellCheck={false}
            onChange={(event) => {
              setIsSample(event.currentTarget.value === sampleRequirement);
            }}
            className="font-display text-h3 font-normal text-ink-strong"
          />
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <CheckButton />
            <CheckStatus state={state} />
          </div>
          {checked ? null : <Stages />}
          {state.status === "needs_clarification" ? (
            <ul className="mt-4 flex list-disc flex-col gap-1 pl-5 text-sm text-warn-fg">
              {state.questions.map((question, index) => (
                // Questions come in the compiler's order and are never reordered.
                <li key={index}>{question}</li>
              ))}
            </ul>
          ) : null}
        </Card>

        {/*
         * No role prop: only an operator reaches this screen, the page refuses anyone else, and
         * the action checks the role again on the server. A prop here would be a branch that is
         * always true and never exercised.
         */}
        {checked && state.gate.passed ? (
          <ProposeCard propose={propose} state={proposeState} />
        ) : null}

        {vocabulary}
      </div>

      <div className="flex min-w-0 flex-col gap-6">
        {checked ? (
          <>
            <GateSection gate={state.gate} demoModel={state.demoModel} />
            <RulesSection rules={state.rules} cedar={state.cedar} />
          </>
        ) : null}
      </div>
    </form>
  );
}
