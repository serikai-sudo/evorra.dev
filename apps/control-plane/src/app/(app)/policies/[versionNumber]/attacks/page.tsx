import { workspacePage } from "@/lib/workspace-request";
import { Alert } from "@mcpshield/ui/components/alert";
import { Card } from "@mcpshield/ui/components/card";
import type { Metadata } from "next";
import type { JSX } from "react";

import { AttackTheater } from "@/components/attack-theater";
import { RunAttacks } from "@/components/run-attacks";
import { RunRefresh } from "@/components/run-refresh";
import { resultsAreForVersion, RUN_REFUSAL_TEXT, theaterView } from "@/lib/attack-theater-view";
import { getLiveAttacksSnapshot, type AttackRunState } from "@/lib/live-attacks";
import type { PolicyDetail } from "@/lib/policies";
import { hasRole, readSession } from "@/lib/session";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Attacks" };

/**
 * The Attacks tab: the twenty-attack corpus against the live composition, scored.
 *
 * The page reads what the process has run and never runs anything itself. A run costs seconds of
 * the deployment's CPU, so a page that ran on view would spend that on every refresh; an operator
 * asks for a run with the button, and the action checks the role again on the server.
 *
 * The run is of the policy the endpoint is enforcing, whichever version of the register this tab
 * sits under. When the two differ the page says so above the results and invents nothing for the
 * version in view: there is no per-version run, and a number that nothing produced would be a claim.
 */
async function AttacksPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  const found = await loadVersionTab(params);
  if (found === undefined) {
    return null;
  }
  // Reading the results is reviewer work; producing them spends CPU on real attacks, so the button
  // is not in a reviewer's HTML at all.
  const session = await readSession();
  const mayRun = session.kind === "signed_in" && hasRole(session.session, "operator");
  const state = getLiveAttacksSnapshot();
  return (
    <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <Body
        state={state}
        policy={found.policy}
        endpointStarted={found.endpointStarted}
        mayRun={mayRun}
      />
    </div>
  );
}

function Body({
  state,
  policy,
  endpointStarted,
  mayRun,
}: {
  readonly state: AttackRunState;
  readonly policy: PolicyDetail;
  readonly endpointStarted: boolean;
  readonly mayRun: boolean;
}): JSX.Element {
  switch (state.kind) {
    case "none":
      return (
        <Card>
          <div
            className="flex flex-wrap items-start justify-between gap-4"
            data-testid="attacks-state"
            data-kind="none"
          >
            <div className="min-w-0">
              <h2 className="font-display text-h3 font-bold text-ink-strong">
                No attack run in this process yet
              </h2>
              <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
                Attacks run against the policy the endpoint is enforcing, not against a version of
                the register.
                {endpointStarted
                  ? ""
                  : " The endpoint has not been built in this process; a run builds it first."}
              </p>
              {mayRun ? null : (
                <p className="mt-2 max-w-[70ch] text-sm text-ink-muted">
                  An operator can start a run.
                </p>
              )}
            </div>
            {mayRun ? <RunAttacks /> : null}
          </div>
        </Card>
      );
    case "running":
      return (
        <Card>
          <div role="status" aria-busy="true" data-testid="attacks-state" data-kind="running">
            <h2 className="font-display text-h3 font-bold text-ink-strong">
              Running the twenty attacks…
            </h2>
            <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
              The corpus is running against the live composition. This page refreshes on its own and
              shows the results when the run settles.
            </p>
          </div>
          <RunRefresh running />
        </Card>
      );
    case "failed":
      return (
        <div className="flex flex-col gap-4" data-testid="attacks-state" data-kind="failed">
          <Alert tone="err" title="The last run refused">
            {RUN_REFUSAL_TEXT[state.code] ?? `The run refused at ${state.code}.`}
          </Alert>
          {mayRun ? (
            <div className="flex justify-end">
              <RunAttacks />
            </div>
          ) : null}
        </div>
      );
    case "ran": {
      const view = theaterView(state.record);
      const notDeployed = !resultsAreForVersion(view, policy.irHash);
      return (
        <AttackTheater
          view={view}
          {...(mayRun ? { action: <RunAttacks rerun /> } : {})}
          notices={
            <>
              {notDeployed ? (
                <Alert tone="warn" data-testid="not-deployed-note">
                  These results are for the policy the endpoint is enforcing (
                  <span className="font-mono">{view.irId}</span>), not for version{" "}
                  {policy.versionNumber}. Attacks run against the deployed policy; this version is
                  not deployed.
                </Alert>
              ) : null}
              {state.staleAttempt === undefined ? null : (
                <Alert tone="warn" data-testid="stale-attempt">
                  A later run refused: {RUN_REFUSAL_TEXT[state.staleAttempt.code]} The results below
                  are from the last completed run.
                </Alert>
              )}
            </>
          }
        />
      );
    }
  }
}

export default workspacePage(AttacksPage);
