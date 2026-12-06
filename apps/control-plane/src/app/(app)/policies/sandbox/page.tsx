import { workspacePage } from "@/lib/workspace-request";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { RunRefresh } from "@/components/run-refresh";
import { SandboxView } from "@/components/sandbox-view";
import { readModelConfig } from "@/env";
import { readPolicy, stageSnapshot } from "@/lib/sandbox";

export const metadata: Metadata = { title: "Policy sandbox" };

/** The policy and the stages live in this process, so every view is read per request. */
export const dynamic = "force-dynamic";

/**
 * A stage is seconds of CPU, and the action that runs one waits for it. Platforms that cut a
 * server function off after a few seconds would otherwise kill the corpus mid-run.
 */
export const maxDuration = 60;

type Props = {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
};

/**
 * The sandbox: any signed-in role watches a rule go through the whole pipeline.
 *
 * No role gate, because there is nothing here to gate. The screen proposes nothing, approves
 * nothing, deploys nothing and writes to no database: a policy is compiled in this process, looked
 * at, and forgotten when the deployment restarts. Writing to the register is a different screen
 * behind a different gate, and this one does not touch it.
 *
 * The one value read off the query string is an IR address, and it is only ever looked up in what
 * this process holds — never echoed into the page.
 */
async function SandboxPage({ searchParams }: Props): Promise<JSX.Element> {
  const params = await searchParams;
  const requested = params["policy"];
  const shown = readPolicy(typeof requested === "string" ? requested : undefined);
  const stages = stageSnapshot(shown.policy.irId);
  const model = readModelConfig(process.env).kind;

  return (
    <>
      <ScreenHeader
        title="Policy sandbox"
        subtitle="Compile a rule and look at every layer, attack, proof and document it produces. Nothing here is proposed, approved or deployed."
        back={{ label: "Policies", href: "/policies" }}
        actions={<StatusPill tone="neutral">nothing is recorded</StatusPill>}
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <SandboxView shown={shown} stages={stages} model={model} />
        {/* A stage another viewer started: this page shows it when it settles. */}
        <RunRefresh running={stages.running !== undefined} />
      </div>
    </>
  );
}

export default workspacePage(SandboxPage);
