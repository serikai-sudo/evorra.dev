import { workspacePage } from "@/lib/workspace-request";
import type { Metadata } from "next";
import type { JSX } from "react";

import { PlannedView } from "@/components/planned-view";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · History" };

async function HistoryPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  if ((await loadVersionTab(params)) === undefined) {
    return null;
  }
  return (
    <PlannedView
      name="History"
      shows={[
        "The register's timeline of this version: proposed, approved, deployed",
        "Who acted and when, as the audit chain recorded it",
        "The signed checkpoints that anchor those entries",
      ]}
    />
  );
}

export default workspacePage(HistoryPage);
