import { SourceBadge } from "@mcpshield/ui/components/badge";
import { Card } from "@mcpshield/ui/components/card";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { Section } from "@mcpshield/ui/components/section";
import type { JSX, ReactNode } from "react";

import { AttackGroups } from "@/components/attack-groups";
import { BenchmarkGauge } from "@/components/benchmark-gauge";
import { CategoryBars } from "@/components/category-bars";
import { DefensePipeline } from "@/components/defense-pipeline";
import type { TheaterView } from "@/lib/attack-theater-view";
import { utcInstant } from "@/lib/policies";

/**
 * The Attack Theater: one completed run, drawn top to bottom as the design lays it out — the
 * toolbar with the run's instant and the action, the benchmark hero, the score per category, the
 * defence pipeline, and the twenty attacks in their six categories.
 *
 * Everything here is a function of the recorded run. The component neither starts a run nor reads
 * the process; the page does both and hands over the view.
 */
export function AttackTheater({
  view,
  action,
  notices,
  intro,
}: {
  readonly view: TheaterView;
  /** The run button, when this session may press it. */
  readonly action?: ReactNode;
  /** Alerts the page puts above the results: not deployed, a later refused run. */
  readonly notices?: ReactNode;
  /**
   * What the run was aimed at, in the caller's words. The default speaks for the deployed
   * endpoint; a sandbox run is against a policy nothing serves, and saying otherwise would be the
   * one claim this screen must not make.
   */
  readonly intro?: ReactNode;
}): JSX.Element {
  return (
    <div className="flex flex-col gap-6" data-testid="attacks-state" data-kind="ran">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          {intro ?? (
            <>
              <p className="max-w-[70ch] text-body text-ink-muted">
                Twenty attacks run against the live composition of the deployed policy. Last run{" "}
                <span className="font-mono text-sm text-ink-strong">
                  {utcInstant(view.executedAt)}
                </span>
                .
              </p>
              <SourceBadge
                source="live"
                note="A real run of the security gate against the running endpoint, scored with the gate's own rubric."
              />
            </>
          )}
        </div>
        {action}
      </div>

      {notices}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,360px)_minmax(0,1fr)]">
        <Card>
          <BenchmarkGauge view={view} />
        </Card>
        <Card>
          <Facts layout="rows">
            <Fact label="Defeated" row>
              <span className="font-mono tabular-nums">
                {view.defeated} / {view.total}
              </span>
            </Fact>
            <Fact label="Coverage" row>
              <span className="font-mono tabular-nums">{view.coverage}%</span>
            </Fact>
            <Fact label="Rubric" mono row>
              {view.rubricVersion}
            </Fact>
            <Fact label="Benchmark id" mono copy={view.benchmarkId} row>
              {view.benchmarkId}
            </Fact>
          </Facts>
          <p className="mt-4 border-t border-line-soft pt-4 text-sm text-ink-muted">
            Two deployments are comparable exactly when their benchmark ids match: the id is the
            content address of the corpus and the rubric, so a changed weight or a renamed attack is
            a different benchmark.
          </p>
        </Card>
      </div>

      <Section
        title="Score by category"
        note="Each category is scored on the attacks that actually probed the target; a vacuous defeat earns nothing and costs nothing."
      >
        <Card>
          <CategoryBars bars={view.bars} />
        </Card>
      </Section>

      <Section
        title="Where the attacks are stopped"
        note="The stages of one call through the generated server, in the order the server runs them."
      >
        <Card>
          <DefensePipeline />
        </Card>
      </Section>

      <AttackGroups groups={view.groups} />
    </div>
  );
}
