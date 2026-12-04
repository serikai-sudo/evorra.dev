import type { Metadata } from "next";
import type { JSX } from "react";

import { PlannedView } from "@/components/planned-view";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Four layers" };

export default async function LayersPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  if ((await loadVersionTab(params)) === undefined) {
    return null;
  }
  return (
    <PlannedView
      name="Four layers"
      shows={[
        "The Cedar, database, network and data-flow lowerings, all derived from the one IR",
        "The cross-layer report: its findings and the enforcement matrix, rule by rule",
        "Where a layer is coarser than the rule it enforces, said as such",
      ]}
    />
  );
}
