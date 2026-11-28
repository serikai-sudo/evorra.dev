import { Card } from "@mcpshield/ui/components/card";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ScreenHeader } from "@/components/app-shell";

export const metadata: Metadata = { title: "Docs" };

export default function DocsPage(): JSX.Element {
  return (
    <>
      <ScreenHeader title="Documentation" subtitle="How this platform decides and what it signs." />
      <div className="px-10 py-8">
        <Card>
          <p className="max-w-[70ch] text-[14px] text-ink-muted">
            The written pages land in a later step. Until then the two screens that explain the most
            are Evidence, which shows what a regulator can check offline, and a policy, which shows
            the rule in plain English next to the Cedar it compiled to.
          </p>
        </Card>
      </div>
    </>
  );
}
