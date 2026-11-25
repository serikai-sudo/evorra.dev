import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX } from "react";

import { IconPlus } from "@/components/icons";
import { PageFooter } from "@/components/page-footer";
import { PolicyCard } from "@/components/policy-card";
import { TopBar } from "@/components/top-bar";
import { getBackend, showsDemoData } from "@/lib/backend";

export const metadata: Metadata = { title: "Policies" };

// The API health check in the footer is evaluated per request, never at build time.
export const dynamic = "force-dynamic";

export default function PoliciesPage(): JSX.Element {
  const loaded = getBackend().policies();
  const { policies, filters } = loaded.data;

  return (
    <>
      <TopBar active="policies" />
      <main className="flex-1">
        <div className="flex items-end justify-between gap-12 px-12 pt-[52px] pb-7">
          <div className="max-w-[640px]">
            <h1 className="font-serif text-[60px] leading-none font-normal tracking-[-1.2px] text-ink-900">
              Policies
            </h1>
            <p className="mt-3.5 text-[15px] leading-[1.55] text-ink-600">
              Write a rule in plain English — like a security memo. We turn it into a strict access
              check and a secure server, and we keep a receipt of every decision for your auditor.
            </p>
          </div>
          <Link
            href="/policies/new"
            className="inline-flex shrink-0 items-center gap-2.5 rounded-full bg-ink-900 px-[22px] py-3.5 text-sm font-medium text-beige-bg"
          >
            <span>Write a new policy</span>
            <IconPlus />
          </Link>
        </div>

        {/* Filters are display-only in v1: there is no policy registry to filter yet. */}
        <div className="flex flex-wrap gap-2 px-12 pb-6">
          {filters.map((filter) => (
            <button
              key={filter.label}
              type="button"
              aria-pressed={filter.tone === "active"}
              aria-disabled="true"
              className={cn(
                "rounded-full px-3.5 py-2 text-[13px]",
                filter.tone === "active" && "bg-ink-900 font-medium text-beige-bg",
                filter.tone === "neutral" && "border border-beige-line text-ink-900",
                filter.tone === "danger" && "border border-brick-200 text-brick-500",
              )}
            >
              {filter.label} · {filter.count}
            </button>
          ))}
        </div>

        <div className="flex flex-col gap-4 px-12 pb-14">
          {policies.map((policy) => (
            <PolicyCard key={policy.id} policy={policy} />
          ))}
        </div>
      </main>
      <PageFooter demo={showsDemoData(loaded)} />
    </>
  );
}
