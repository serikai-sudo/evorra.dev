import { workspacePage } from "@/lib/workspace-request";
import type { Metadata } from "next";
import type { JSX } from "react";

import { PlannedView } from "@/components/planned-view";
import { loadVersionTab, type VersionParams } from "@/lib/version-hub";

export const metadata: Metadata = { title: "Policy version · Evidence" };

async function EvidencePage({
  params,
}: {
  readonly params: VersionParams;
}): Promise<JSX.Element | null> {
  if ((await loadVersionTab(params)) === undefined) {
    return null;
  }
  return (
    <PlannedView
      name="Evidence"
      shows={[
        "The part of the Evidence Passport this version contributes, and the passport's verdict",
        "The signed approval of this version, verified with the deployment's public key",
        "The nested documents each attestation rests on: tool manifest, checkpoint, approval",
      ]}
    />
  );
}

export default workspacePage(EvidencePage);
