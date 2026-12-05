import { workspacePage } from "@/lib/workspace-request";
import type { Metadata } from "next";
import type { JSX } from "react";

import { PlannedView } from "@/components/planned-view";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Cedar" };

async function CedarPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  if ((await loadVersionTab(params)) === undefined) {
    return null;
  }
  return (
    <PlannedView
      name="Cedar"
      shows={[
        "The Cedar policies compiled from this version's IR, each under its id",
        "The authorization schema the arguments are checked against: a closed record",
        "The bundle digest that the signed tool manifest binds to this compilation",
      ]}
    />
  );
}

export default workspacePage(CedarPage);
