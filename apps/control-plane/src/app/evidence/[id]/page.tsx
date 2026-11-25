import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { JSX } from "react";

import {
  IconCheck,
  IconDownload,
  IconFileCheck,
  IconFileDown,
  IconFileText,
  IconLock,
  IconShield,
  IconTerminal,
} from "@/components/icons";
import { PageFooter } from "@/components/page-footer";
import { CardLabel } from "@/components/section-heading";
import { StatusChip } from "@/components/status-chip";
import { Breadcrumb, TopBar } from "@/components/top-bar";
import { getBackend, showsDemoData } from "@/lib/backend";
import type { EvidenceIcon } from "@/lib/fixtures";

export const metadata: Metadata = { title: "Report for your regulator" };

export const dynamic = "force-dynamic";

const FILE_ICONS: Readonly<Record<EvidenceIcon, () => JSX.Element>> = {
  "file-text": () => <IconFileText className="text-ink-600" />,
  "file-check": () => <IconFileCheck className="text-ink-600" />,
  "file-down": () => <IconFileDown className="text-ink-600" />,
  lock: () => <IconLock className="text-swamp-500" />,
  shield: () => <IconShield className="text-swamp-500" />,
  terminal: () => <IconTerminal className="text-ink-600" />,
};

const PROOFS = [
  "The rule was in place, in your own words, approved by your team",
  "Every decision was recorded in order and can't be edited after the fact",
  "The server survived 20 known types of attack",
  "If someone tampered with any part, the check script catches it",
] as const;

function AboutRow({
  label,
  children,
  last = false,
}: {
  readonly label: string;
  readonly children: JSX.Element | string;
  readonly last?: boolean;
}): JSX.Element {
  return (
    <>
      <div className="mb-1 text-[11px] text-ink-600">{label}</div>
      <div className={cn("text-[13px] text-ink-900", !last && "mb-3")}>{children}</div>
    </>
  );
}

export default async function EvidencePage({
  params,
}: {
  readonly params: Promise<{ id: string }>;
}): Promise<JSX.Element> {
  const loaded = getBackend().evidence((await params).id);
  if (loaded === undefined) {
    notFound();
  }
  const pack = loaded.data;

  return (
    <>
      <TopBar active="reports" />
      <main className="flex-1">
        <Breadcrumb parent="Reports" href="/evidence/credit-dossier" current={pack.policyTitle} />

        <div className="max-w-[860px] px-12 pt-4 pb-8">
          <h1 className="font-serif text-[60px] leading-none font-normal tracking-[-1.2px] text-ink-900">
            Report for your regulator
          </h1>
          <p className="mt-4 text-base leading-[1.6] text-ink-600">
            One digitally signed file that proves, on its own, that your rule was in place and did
            its job. Your regulator can open it on their own laptop, without any of our software,
            and check that nothing has been tampered with.
          </p>
        </div>

        <div className="flex flex-wrap items-start gap-7 px-12 pb-12">
          <div className="flex min-w-0 flex-[1_1_720px] flex-col gap-5">
            <section className="rounded-[20px] border border-beige-line bg-beige-surface px-8 py-7">
              <div className="mb-[22px] flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardLabel className="mb-1.5">What&apos;s inside</CardLabel>
                  <h2 className="font-serif text-[28px] leading-none font-normal tracking-[-0.3px] text-ink-900">
                    {pack.headline}
                  </h2>
                </div>
                <StatusChip tone="green">Ready</StatusChip>
              </div>

              <ul className="flex flex-col gap-0.5">
                {pack.files.map((file) => {
                  const Icon = FILE_ICONS[file.icon];
                  return (
                    <li
                      key={file.file}
                      data-testid="evidence-file"
                      className="flex items-center gap-4 rounded-[10px] bg-beige-bg px-4 py-3.5"
                    >
                      <Icon />
                      <div className="min-w-0 flex-1">
                        <div className="text-sm font-medium text-ink-900">{file.title}</div>
                        <div className="text-xs text-ink-600">{file.description}</div>
                      </div>
                      <span className="font-mono text-[11px] text-ink-400">{file.file}</span>
                    </li>
                  );
                })}
              </ul>

              {/* The evidence package is built in step `evidence`: not wired yet. */}
              <div className="mt-6 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  aria-disabled="true"
                  className="inline-flex items-center gap-2.5 rounded-full bg-ink-900 px-6 py-3.5 text-sm font-medium text-beige-bg"
                >
                  <IconDownload />
                  Download the report
                </button>
                <button
                  type="button"
                  aria-disabled="true"
                  className="rounded-full border border-beige-line px-5 py-3 text-[13px] text-ink-900"
                >
                  Rebuild from latest activity
                </button>
                <span className="ml-1 text-xs text-ink-400">
                  Filename · <span className="font-mono">{pack.filename}</span>
                </span>
              </div>
            </section>

            <section className="rounded-[20px] bg-ink-900 px-8 py-7 text-beige-bg">
              <div className="mb-1.5 flex flex-wrap items-baseline justify-between gap-3">
                <h2 className="font-serif text-[26px] font-normal tracking-[-0.3px]">
                  How your regulator checks it
                </h2>
                <span className="text-xs text-night-400">
                  four commands · no internet · no evorra
                </span>
              </div>
              <p className="mb-3.5 text-[13px] leading-[1.55] text-night-300">
                They unzip the report, run one script, and read four green check-marks. If anyone
                changed a single decision after the fact, the last line reads{" "}
                <b className="text-brick-300">tampered</b> instead of{" "}
                <b className="text-swamp-200">verified</b>.
              </p>
              <pre className="overflow-x-auto rounded-xl bg-night-950 px-5 py-[18px] font-mono text-xs leading-[1.7] text-swamp-200">
                {pack.terminal.commands.map((line) => (
                  <span key={line.command} className="block">
                    <span className="text-night-500">$</span> {line.command}
                    {line.flag === undefined ? null : (
                      <>
                        {" "}
                        <span className="text-night-400">{line.flag}</span>
                      </>
                    )}
                  </span>
                ))}
                {pack.terminal.checks.map((check) => (
                  <span key={check} className="block">
                    <span className="text-swamp-500">✓</span> {check}
                  </span>
                ))}
                <span className="block font-semibold text-swamp-200">{pack.terminal.verdict}</span>
              </pre>
            </section>
          </div>

          <aside className="flex flex-[0_0_340px] flex-col gap-4">
            <div className="rounded-2xl border border-beige-line bg-beige-surface px-[22px] py-5">
              <CardLabel className="mb-3.5">What this proves</CardLabel>
              <ul className="flex flex-col gap-3">
                {PROOFS.map((proof) => (
                  <li key={proof} className="flex items-start gap-2.5">
                    <IconCheck size={16} className="mt-0.5 shrink-0 text-swamp-500" />
                    <span className="text-[13px] leading-[1.5] text-ink-900">{proof}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-2xl border border-beige-line bg-beige-surface px-[22px] py-5">
              <CardLabel className="mb-2.5">About this report</CardLabel>
              <AboutRow label="Which policy">
                <>
                  {pack.about.policy} <span className="text-ink-400">{pack.about.version}</span>
                </>
              </AboutRow>
              <AboutRow label="Covers decisions">{pack.about.decisions}</AboutRow>
              <AboutRow label="Covers period">{pack.about.period}</AboutRow>
              <AboutRow label="Prepared by" last>
                {pack.about.preparedBy}
              </AboutRow>
            </div>

            <div className="rounded-2xl border border-brick-200 px-5 py-[18px]">
              <CardLabel tone="danger" className="mb-2">
                Send the key separately
              </CardLabel>
              <p className="text-xs leading-[1.55] text-ink-600">
                To check the signature, your regulator needs your{" "}
                <b className="text-ink-900">public key</b>. Send it through a different channel than
                the report — email the report, hand over the key in person or by SMS. That way if
                one channel is intercepted, the proof still holds.
              </p>
            </div>
          </aside>
        </div>
      </main>
      <PageFooter demo={showsDemoData(loaded)} />
    </>
  );
}
