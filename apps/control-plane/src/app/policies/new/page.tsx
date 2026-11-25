import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import type { JSX } from "react";

import { PageFooter } from "@/components/page-footer";
import { PolicyComposer } from "@/components/policy-composer";
import { CardLabel } from "@/components/section-heading";
import { Breadcrumb, TopBar } from "@/components/top-bar";
import { getBackend, showsDemoData } from "@/lib/backend";
import { MAX_REQUIREMENT_LENGTH } from "@/lib/compile";
import { SAMPLE_REQUIREMENT } from "@/lib/fixtures";

export const metadata: Metadata = { title: "Write a policy" };

export const dynamic = "force-dynamic";

function VocabularyGroup({
  title,
  count,
  children,
}: {
  readonly title: string;
  readonly count: number;
  readonly children: JSX.Element;
}): JSX.Element {
  return (
    <div className="mb-4 last:mb-0">
      <div className="mb-2 text-xs text-ink-600">
        {title} · {count}
      </div>
      {children}
    </div>
  );
}

export default function NewPolicyPage(): JSX.Element {
  const loaded = getBackend().vocabulary();
  const vocabulary = loaded.data;
  const moreBranches = vocabulary.branches.total - vocabulary.branches.named.length;

  return (
    <>
      <TopBar active="policies" />
      <main className="flex-1">
        <Breadcrumb parent="Policies" href="/policies" current="New policy" />
        <div className="flex items-start gap-8 px-12 pt-4 pb-12">
          <div className="flex min-w-0 flex-[1_1_820px] flex-col gap-6">
            <div>
              <h1 className="font-serif text-[52px] leading-none font-normal tracking-[-1.2px] text-ink-900">
                Write a policy
              </h1>
              <p className="mt-3.5 text-[15px] leading-[1.55] text-ink-600">
                Write your rule in plain English, the way you would describe it in a security memo.
                We turn it into a strict access check, run twenty attacks against it, and show you
                what was built before anything goes live.
              </p>
            </div>
            <PolicyComposer
              sampleRequirement={SAMPLE_REQUIREMENT}
              maxLength={MAX_REQUIREMENT_LENGTH}
            />
          </div>

          <aside
            aria-label="Your vocabulary"
            className="sticky top-5 flex flex-[0_0_340px] flex-col gap-4"
          >
            <div className="rounded-2xl border border-beige-line bg-beige-surface px-[22px] py-5">
              <CardLabel className="mb-1.5">Your vocabulary</CardLabel>
              <p className="mb-4 text-xs leading-[1.5] text-ink-400">
                The names, roles and places we know. If your rule mentions something we don&apos;t
                know, we&apos;ll ask.
              </p>

              <VocabularyGroup title="Actions" count={vocabulary.actions.length}>
                <ul className="flex flex-col gap-1">
                  {vocabulary.actions.map((action) => (
                    <li key={action.id} className="text-xs text-ink-900">
                      {action.label} <span className="text-ink-400">({action.id})</span>
                    </li>
                  ))}
                </ul>
              </VocabularyGroup>

              <VocabularyGroup title="Roles" count={vocabulary.roles.length}>
                <ul className="flex flex-col gap-1">
                  {vocabulary.roles.map((role) => (
                    <li key={role.id} className="text-xs text-ink-900">
                      {role.label}
                    </li>
                  ))}
                </ul>
              </VocabularyGroup>

              <VocabularyGroup title="Branches" count={vocabulary.branches.total}>
                <p className="text-xs text-ink-900">
                  {vocabulary.branches.named.map((branch) => branch.label).join(" · ")}
                  {moreBranches > 0 ? (
                    <>
                      {" · "}
                      <span className="text-ink-400">+{moreBranches} more</span>
                    </>
                  ) : null}
                </p>
              </VocabularyGroup>

              <VocabularyGroup title="Data sensitivity" count={vocabulary.dataClasses.length}>
                <ul className="flex flex-col gap-1">
                  {vocabulary.dataClasses.map((dataClass) => (
                    <li
                      key={dataClass.id}
                      className={cn(
                        "text-xs",
                        dataClass.sensitive ? "font-medium text-brick-500" : "text-ink-900",
                      )}
                    >
                      {dataClass.label}
                    </li>
                  ))}
                </ul>
              </VocabularyGroup>
            </div>

            <div className="rounded-2xl border border-beige-line px-5 py-[18px]">
              <CardLabel className="mb-2">Default is &quot;no&quot;</CardLabel>
              <p className="text-xs leading-[1.55] text-ink-600">
                Nothing is allowed unless a rule explicitly allows it. If two rules contradict or
                something is unclear, we ask — we don&apos;t guess.
              </p>
            </div>
          </aside>
        </div>
      </main>
      <PageFooter demo={showsDemoData(loaded)} />
    </>
  );
}
