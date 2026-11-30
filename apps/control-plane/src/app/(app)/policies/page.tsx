import { Card } from "@mcpshield/ui/components/card";
import { MetricTile } from "@mcpshield/ui/components/metric-tile";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill, type StatusTone } from "@mcpshield/ui/components/status-pill";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { getBackend, type DeployedPolicy } from "@/lib/backend";
import { getLiveServerSnapshot } from "@/lib/mcp-server";
import { bareIrHash, countPolicies, type PolicyStatus, type PolicySummary } from "@/lib/policies";
import { hasRole, readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Policies" };

/** The register and the state of the live server are read per request, never at build time. */
export const dynamic = "force-dynamic";

/** The one server this deployment serves; the registry of servers arrives with deploy. */
const LIVE_SERVER_ID = "credit-dossier";

const STATUS_TONE: Readonly<Record<PolicyStatus, StatusTone>> = {
  deployed: "ok",
  approved: "accent",
  pending: "warn",
  blocked: "err",
};

const STATUS_LABEL: Readonly<Record<PolicyStatus, string>> = {
  deployed: "deployed",
  approved: "approved",
  pending: "awaiting approval",
  blocked: "blocked by gate",
};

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

/** UTC to the minute. An auditor comparing a row with a signed artifact needs no local time. */
function instant(iso: string | undefined): string {
  if (iso === undefined) {
    return "—";
  }
  const at = new Date(iso);
  return Number.isNaN(at.getTime())
    ? "—"
    : `${at.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

export default async function PoliciesPage(): Promise<JSX.Element> {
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
            {mayWrite ? (
              <Link
                href="/policies/new"
                className="rounded-lg bg-accent px-4 py-2 text-[13.5px] font-medium text-beige-surface hover:bg-accent-strong"
              >
                + New policy
              </Link>
            ) : null}
          </>
        }
      />

      <div className="px-10 py-8">
        {loaded.source === "unavailable" ? <Unavailable /> : <Register policies={loaded.data} />}
      </div>
    </>
  );
}

function Unavailable(): JSX.Element {
  return (
    <Card>
      <h2 className="font-display text-[18px] font-semibold text-ink-strong">
        The policy register is unavailable
      </h2>
      <p className="mt-2 max-w-[70ch] text-[14px] text-ink-muted">
        This screen reads `policy_versions`, and the database is either not configured or did not
        answer. It shows nothing rather than sample policies: a list of rules your bank never
        approved would be worse than an empty one.
      </p>
    </Card>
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
          <h2 className="font-display text-[18px] font-semibold text-ink-strong">
            No policies yet
          </h2>
          <p className="mt-2 max-w-[70ch] text-[14px] text-ink-muted">
            The register is empty. A policy appears here once an operator compiles a rule and
            proposes it, and it becomes approved once a second operator signs it off.
          </p>
        </Card>
      ) : (
        <Card className="mt-8 overflow-hidden" padded={false}>
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">Policy versions, newest first</caption>
            <thead>
              <tr className="border-b border-beige-line bg-beige-bg text-[11.5px] tracking-[0.04em] text-ink-soft uppercase">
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
                  className="border-b border-beige-line-soft last:border-b-0 hover:bg-beige-bg"
                >
                  <td className="px-5 py-4">
                    <Link
                      href={`/policies/${String(policy.versionNumber)}`}
                      className="font-medium text-ink-strong hover:text-accent"
                    >
                      {policy.name}
                    </Link>
                    <MonoLabel className="mt-1 normal-case">
                      ir-{policy.irHashPrefix} · by {policy.authorSub}
                    </MonoLabel>
                  </td>
                  <td className="px-5 py-4">
                    <StatusPill tone={STATUS_TONE[policy.status]}>
                      {STATUS_LABEL[policy.status]}
                    </StatusPill>
                  </td>
                  {/* No run is recorded against a version, so this column has nothing to say. */}
                  <td className="px-5 py-4 font-mono text-[12.5px] text-ink-dim">not recorded</td>
                  <td className="px-5 py-4 font-mono text-[12.5px] text-ink-muted">
                    #{policy.versionNumber}
                  </td>
                  <td className="px-5 py-4 font-mono text-[12.5px] text-ink-muted">
                    {instant(policy.approvedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </>
  );
}
