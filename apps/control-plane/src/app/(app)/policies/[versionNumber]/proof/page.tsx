import { workspacePage } from "@/lib/workspace-request";
import type { Metadata } from "next";
import type { JSX } from "react";

import { PlannedView } from "@/components/planned-view";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Proof" };

async function ProofPage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  if ((await loadVersionTab(params)) === undefined) {
    return null;
  }
  return (
    <PlannedView
      name="Proof"
      shows={[
        "The Proof Engine report: five properties checked over the full request lattice",
        "Each property as proven, refuted or undecided, with a minimal counterexample when refuted",
        "The assumptions the proof rests on, by name",
      ]}
    />
  );
}

export default workspacePage(ProofPage);
