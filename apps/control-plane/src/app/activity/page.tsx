import type { Metadata } from "next";
import type { JSX } from "react";

import { PageFooter } from "@/components/page-footer";
import { TopBar } from "@/components/top-bar";

export const metadata: Metadata = { title: "Activity" };

export const dynamic = "force-dynamic";

export default function ActivityPage(): JSX.Element {
  return (
    <>
      <TopBar active="activity" />
      <main className="flex-1 px-12 pt-[52px] pb-14">
        <h1 className="font-serif text-[60px] leading-none font-normal tracking-[-1.2px] text-ink-900">
          Activity
        </h1>
        <p className="mt-3.5 text-[15px] leading-[1.55] text-ink-600">Coming soon.</p>
      </main>
      <PageFooter demo={false} />
    </>
  );
}
