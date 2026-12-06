import { workspacePage } from "@/lib/workspace-request";
import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill, type StatusTone } from "@mcpshield/ui/components/status-pill";
import { TableScroll } from "@mcpshield/ui/components/table-scroll";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { ProposeSample } from "@/components/propose-sample";
import { Unavailable } from "@/components/unavailable";
import { getBackend, type DeployedPolicy } from "@/lib/backend";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import {
  bareIrHash,
  countPolicies,
  LIVE_SERVER_ID,
  POLICY_STATUS_LABEL,
  POLICY_STATUS_TONE,
  utcInstant,
  type PolicySummary,
} from "@/lib/policies";
import { hasRole, readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Policies" };

/** The register and the state of the live server are read per request, never at build time. */
export const dynamic = "force-dynamic";

/**
 * Whether the MCP endpoint is serving, read from the composition only if it is already up.
 *
 * Not a request to `/api/mcp`. That route is a POST and reaching it would start a worker thread,
 * open Postgres and verify a signed manifest, which is a strange price for a pill on a list. The
 * third state is the honest one: before anything has called the endpoint, this page does not know
 * that it is down, only that it has not run.
 */
function apiState(): { readonly tone: StatusTone; readonly label: string } {
  const live = getLiveServerSnapshot();
  if (live === undefined) {
    return { tone: "neutral", label: "api · not started" };
  }
  return live.pdp.status().state === "ready"
    ? { tone: "ok", label: "api · live" }
    : { tone: "err", label: "api · down" };
}

function deployedPolicy(): DeployedPolicy | undefined {
  const live = getLiveServerSnapshot();
  const irHash = bareIrHash(live?.irId);
  return irHash === undefined ? undefined : { irHash, serverLabel: LIVE_SERVER_ID };
}

async function PoliciesPage(): Promise<JSX.Element> {
  const state = await readSession();
  const session = state.kind === "signed_in" ? state.session : undefined;
  const mayWrite = session !== undefined && hasRole(session, "operator");

  const loaded = await getBackend().policies(deployedPolicy());
  const api = apiState();

  return (
    <>
      <ScreenHeader
        title="Policies"
        subtitle="Compiled access rules and their deployment state."
        actions={
          <>
            <StatusPill tone={api.tone}>{api.label}</StatusPill>
            {/*
             * Open to every role: the sandbox compiles a rule and shows what it produces, and
             * records nothing. It is the one way a reviewer sees the pipeline at all.
             */}
            <Link
              href="/policies/sandbox"
              className={buttonClassName({ variant: "secondary", size: "sm" })}
            >
              Sandbox
            </Link>
            {mayWrite ? (
              <>
                {/*
                 * The rule is built into this build, so this records a pending version with no
                 * model connected and no text to type — which is the only way four eyes has
                 * anything to approve on a deployment that connects no language model.
                 */}
                <ProposeSample />
                <Link
                  href="/policies/new"
                  className={buttonClassName({ variant: "primary", size: "sm" })}
                >
                  + New policy
                </Link>
              </>
            ) : null}
          </>
        }
      />

      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        {loaded.source === "unavailable" ? (
          <Unavailable title="The policy register is unavailable" reason={loaded.reason}>
            It shows nothing rather than sample policies: a list of rules your bank never approved
            would be worse than an empty one.
          </Unavailable>
        ) : (
          <Register policies={loaded.data} />
        )}
      </div>
    </>
  );
}

function Register({ policies }: { readonly policies: readonly PolicySummary[] }): JSX.Element {
  const counts = countPolicies(policies);
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricTile label="Deployed" value={String(counts.deployed)} tone="ok" />
        <MetricTile label="Awaiting approval" value={String(counts.drafts)} />
        <MetricTile label="Blocked by gate" value={String(counts.blocked)} />
        {/*
         * No attack run is stored anywhere: `policy_versions` has no column for one and no other
         * table holds a report. The tile says so instead of printing a number nobody recorded.
         */}
        <MetricTile
          label="Attacks defeated (last)"
          value="not recorded"
          hint="runs are not stored yet"
        />
      </div>

      {policies.length === 0 ? (
        <Card className="mt-8">
          <h2 className="font-display text-h3 font-semibold text-ink-strong">No policies yet</h2>
          <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
            The register is empty. A policy appears here once an operator compiles a rule and
            proposes it, and it becomes approved once a second operator signs it off.
          </p>
          <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
            Meanwhile the whole pipeline runs on the built-in example in the{" "}
            <Link href="/policies/sandbox" className="text-accent-strong underline">
              sandbox
            </Link>
            , which records nothing.
          </p>
        </Card>
      ) : (
        <Card className="mt-8 overflow-hidden" padded={false}>
          <TableScroll label="Policy versions">
            <table className="w-full border-collapse text-left">
              <caption className="sr-only">Policy versions, newest first</caption>
              <thead>
                <tr className="border-b border-line bg-surface-2 text-label text-ink-soft uppercase">
                  <th scope="col" className="px-5 py-3 font-medium">
                    Policy
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Last gate
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Version
                  </th>
                  <th scope="col" className="px-5 py-3 font-medium">
                    Updated
                  </th>
                </tr>
              </thead>
              <tbody>
                {policies.map((policy) => (
                  <tr
                    key={policy.versionNumber}
                    data-testid="policy-row"
                    data-status={policy.status}
                    className="border-b border-line-soft last:border-b-0 hover:bg-surface-2"
                  >
                    <td className="px-5 py-4">
                      <Link
                        href={`/policies/${String(policy.versionNumber)}`}
                        className="rounded text-body font-medium text-ink-strong hover:text-accent"
                      >
                        {policy.name}
                      </Link>
                      <MonoLabel className="mt-1 normal-case">
                        ir-{policy.irHashPrefix} · by {policy.authorSub}
                      </MonoLabel>
                    </td>
                    <td className="px-5 py-4">
                      <StatusPill tone={POLICY_STATUS_TONE[policy.status]}>
                        {POLICY_STATUS_LABEL[policy.status]}
                      </StatusPill>
                    </td>
                    {/* No run is recorded against a version, so this column has nothing to say. */}
                    <td className="px-5 py-4 font-mono text-sm text-ink-dim">not recorded</td>
                    <td className="px-5 py-4 font-mono text-sm text-ink-muted">
                      #{policy.versionNumber}
                    </td>
                    <td className="px-5 py-4 font-mono text-sm whitespace-nowrap text-ink-muted">
                      {utcInstant(policy.approvedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        </Card>
      )}
    </>
  );
}

export default workspacePage(PoliciesPage);
