import { workspacePage } from "@/lib/workspace-request";
import { Alert } from "@mcpshield/ui/components/alert";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import { Card } from "@mcpshield/ui/components/card";
import type { Metadata } from "next";
import type { JSX } from "react";

import { FourLayersBody } from "@/components/four-layers-body";
import { RunRefresh } from "@/components/run-refresh";
import {
  layersAreForVersion,
  readFourLayers,
  type FourLayerState,
  type FourLayerView,
} from "@/lib/four-layers";
import { endpointStatus } from "@/lib/live-server";
import type { PolicyDetail } from "@/lib/policies";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Four layers" };

/**
 * The Four layers tab: the policy the endpoint is enforcing, lowered to Cedar, the database, the
 * network and the data-flow layer, with the cross-layer check over the four.
 *
 * The page reads the composition's outcome and never awaits it: the hub has no loading boundary by
 * design (a 404 must be a 404), so a page that awaited the first build would hold the whole HTML
 * for seconds. While nothing has settled it asks for the endpoint and refreshes itself.
 *
 * The layers are of the policy the endpoint enforces, whichever version of the register this tab
 * sits under. When the two differ the page says so above the layers and invents nothing for the
 * version in view: there is no per-version lowering here, and a matrix nothing produced would be a
 * claim.
 */
async function LayersPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  const found = await loadVersionTab(params);
  if (found === undefined) {
    return null;
  }
  const state = readFourLayers();
  return (
    <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
      <Body state={state} policy={found.policy} />
    </div>
  );
}

function Body({
  state,
  policy,
}: {
  readonly state: FourLayerState;
  readonly policy: PolicyDetail;
}): JSX.Element {
  switch (state.kind) {
    case "building":
      return (
        <Card>
          <div role="status" aria-busy="true" data-testid="four-layers-state" data-kind="building">
            <h2 className="font-display text-h3 font-bold text-ink-strong">
              Composing the endpoint…
            </h2>
            <p className="mt-2 max-w-[70ch] text-body text-ink-muted">
              The four layers are derived from the policy the endpoint enforces, and nothing has
              been served from this process yet. This page refreshes on its own and shows the layers
              when the composition settles.
            </p>
          </div>
          <RunRefresh running />
        </Card>
      );
    case "failed":
      return (
        <div data-testid="four-layers-state" data-kind="failed">
          <Alert tone="err" title="The endpoint did not come up">
            {endpointStatus({ kind: "failed", code: state.code }).detail}
          </Alert>
        </div>
      );
    case "lowering_failed":
      return (
        <div data-testid="four-layers-state" data-kind="lowering_failed">
          <Alert tone="err" title="A layer could not be derived">
            The endpoint is serving, but one lowering refused its IR:{" "}
            <span className="font-mono">
              {state.layer} · {state.code}
            </span>
            . The composition validated the same IR when it started, so this points at the lowering,
            not at the policy.
          </Alert>
        </div>
      );
    case "live":
      return <LiveLayers view={state.view} policy={policy} />;
  }
}

function LiveLayers({
  view,
  policy,
}: {
  readonly view: FourLayerView;
  readonly policy: PolicyDetail;
}): JSX.Element {
  const notDeployed = !layersAreForVersion(view, policy.irHash);
  return (
    <div className="flex flex-col gap-6" data-testid="four-layers-state" data-kind="live">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[70ch] text-body text-ink-muted">
          One Security IR, lowered by the open compiler to four layers and checked against each of
          them.
        </p>
        <SourceBadge
          source="live"
          note="Derived in this process from the policy the endpoint is enforcing."
        />
      </div>

      {notDeployed ? (
        <Alert tone="warn" data-testid="not-deployed-note">
          These layers are for the policy the endpoint is enforcing (
          <span className="font-mono">{view.irId}</span>), not for version {policy.versionNumber}.
          Layers are derived from the deployed policy; this version is not deployed.
        </Alert>
      ) : null}

      <FourLayersBody view={view} />
    </div>
  );
}

export default workspacePage(LayersPage);
