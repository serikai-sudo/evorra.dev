import { workspacePage } from "@/lib/workspace-request";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { notFound } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { Unavailable } from "@/components/unavailable";
import { VersionTabs } from "@/components/version-tabs";
import { POLICY_STATUS_LABEL, POLICY_STATUS_TONE } from "@/lib/policies";
import { readVersionHub, versionNumberOf, type VersionParams } from "@/lib/version-hub";

/**
 * The hub of one policy version: the header every tab shares and the tab bar under it.
 *
 * The register and the state of the live server are read per request, never at build time, and
 * the setting here covers the eight routes below. No `loading.tsx` and no Suspense around the
 * children: either would stream a 200 before a `notFound()` below could set the status, and the
 * console promises a real 404 for an address that is not a version.
 *
 * On a soft navigation between tabs this layout is kept, not re-rendered, so the status pill can
 * lag an approval made elsewhere until the next refresh. Each tab's page is rendered afresh.
 */
export const dynamic = "force-dynamic";

const BACK = { label: "Policies", href: "/policies" } as const;

async function PolicyVersionLayout({
  params,
  children,
}: {
  readonly params: VersionParams;
  readonly children: ReactNode;
}): Promise<JSX.Element> {
  const versionNumber = await versionNumberOf(params);
  const hub = await readVersionHub(versionNumber);
  // A version that is not in the register is not a version, exactly like an unknown server id.
  if (hub.kind === "missing") {
    notFound();
  }
  if (hub.kind === "unavailable") {
    // No tab bar: there is nothing behind any tab, and a layout is not re-rendered on a soft
    // navigation, so a bar here could later sit over live content under a header that still
    // says the register is unavailable. The tab pages render nothing in this state.
    return (
      <>
        <ScreenHeader title={`Version #${String(versionNumber)}`} back={BACK} />
        <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
          <Unavailable title="The policy register is unavailable" reason={hub.reason}>
            This screen reads one version of the register. It shows nothing rather than a version
            your bank never approved.
          </Unavailable>
        </div>
        {children}
      </>
    );
  }
  const { policy } = hub;
  return (
    <>
      <ScreenHeader
        title={`${policy.name} · v${String(policy.versionNumber)}`}
        subtitle={`Version #${String(policy.versionNumber)} of the signed policy register.`}
        mono={`ir-${policy.irHash}`}
        breadcrumbs={[BACK, { label: policy.name }, { label: `v${String(policy.versionNumber)}` }]}
        actions={
          <StatusPill tone={POLICY_STATUS_TONE[policy.status]}>
            {POLICY_STATUS_LABEL[policy.status]}
          </StatusPill>
        }
        tabs={<VersionTabs versionNumber={policy.versionNumber} />}
      />
      {children}
    </>
  );
}

export default workspacePage(PolicyVersionLayout);
