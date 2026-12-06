import { buttonClassName } from "@mcpshield/ui/components/button";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import Link from "next/link";
import type { JSX, ReactNode } from "react";

import { GettingAccess } from "@/components/getting-access";
import { BrandMark } from "@/components/nav-icons";
import { readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Documentation" };

/** Read to offer a signed-in operator the way back; a visitor has none and is not sent anywhere. */
export const dynamic = "force-dynamic";

/** A text link in the public header and footer: the base focus rule draws the ring. */
const TEXT_LINK = cn("rounded text-sm text-ink-muted hover:text-ink", focusRing);

/**
 * Public documentation. Linked from the landing, so it must be reachable without an account: a
 * visitor who clicked it and was bounced to sign in would be the one broken promise on the one page
 * with nobody behind it. Short theses, not a copy of the repository's own notes, and internal
 * links only.
 */
export default async function DocsPage(): Promise<JSX.Element> {
  const session = await readSession();
  const signedIn = session.kind === "signed_in";
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between gap-4 px-5 py-5 sm:px-8 lg:px-10 lg:py-6">
        <Link href="/" className={cn("flex items-center gap-2.5 rounded", focusRing)}>
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-ink-strong">evorra</span>
        </Link>
        <nav aria-label="Docs" className="flex items-center gap-5 sm:gap-7">
          <Link href="/" className={TEXT_LINK}>
            Home
          </Link>
          {signedIn ? (
            <Link
              href="/policies"
              className={cn("rounded text-sm font-medium text-accent", focusRing)}
            >
              Back to the console
            </Link>
          ) : (
            <Link href="/signin" className={buttonClassName({ size: "sm" })}>
              Sign in
            </Link>
          )}
        </nav>
      </header>

      <main className="mx-auto flex w-full max-w-[860px] flex-1 flex-col gap-10 px-5 py-8 sm:px-8 lg:px-10 lg:py-10">
        <div>
          <MonoLabel>documentation</MonoLabel>
          <h1 className="mt-4 font-display text-display font-bold text-ink-strong">
            How this platform decides, and what it signs
          </h1>
          <p className="mt-4 max-w-[64ch] text-body-lg text-ink-muted">
            evorra turns one security rule, written in plain language, into an MCP server that
            cannot break it, and hands your regulator a file they can check without trusting you.
          </p>
        </div>

        <Section label="architecture at a glance" title="A compiler, an enforcer, and evidence">
          <ul className="flex flex-col gap-2 text-body text-ink-muted">
            <Bullet>
              Deny by default. No rule permits it, so it does not happen, in every layer.
            </Bullet>
            <Bullet>
              The policy decision point runs Cedar in a worker thread, isolated so a crash costs one
              denial and a respawn, not the process.
            </Bullet>
            <Bullet>
              Every tool call and every operator action is appended to one tamper-evident hash
              chain, in the order it happened.
            </Bullet>
            <Bullet>
              Self-hosted and air-gapped: no CDN, no outbound call at build or runtime.
            </Bullet>
          </ul>
        </Section>

        <Section label="the compile pipeline" title="From a sentence to a server">
          <ol className="flex flex-col gap-3">
            {STEPS.map((step) => (
              <li key={step.n} className="flex gap-4">
                <span className="font-mono text-sm text-accent">{step.n}</span>
                <span className="text-body text-ink-muted">
                  <span className="font-semibold text-ink-strong">{step.title}.</span> {step.body}
                </span>
              </li>
            ))}
          </ol>
        </Section>

        <Section label="signed artifacts" title="Four documents, one key, separate domains">
          <p className="mb-3 max-w-[64ch] text-body text-ink-muted">
            Each is Ed25519-signed under its own domain prefix, so one artifact&apos;s signature
            cannot be presented as another&apos;s.
          </p>
          <ul className="flex flex-col gap-2 font-mono text-sm text-ink">
            {ARTIFACTS.map((artifact) => (
              <li key={artifact.prefix} className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <code className="text-accent">{artifact.prefix}</code>
                <span className="font-body text-sm text-ink-muted">{artifact.what}</span>
              </li>
            ))}
          </ul>
        </Section>

        <Section label="coverage" title="Twenty-five domains, and an honest status">
          <p className="max-w-[64ch] text-body text-ink-muted">
            The Evidence Passport carries the coverage of all 25 security domains. Only the four
            domains with a method a prover can exhaust may read <Tone>proven</Tone>; the ones with a
            signed mechanism read <Tone>enforced</Tone>; the rest read what they are. No domain
            outside the formally verifiable four can ever read proven, in the producer and in the
            verifier alike.
          </p>
          <p className="mt-3 text-body text-ink-muted">
            A regulator checks it with the{" "}
            <Link
              href="/evidence/credit-dossier"
              className={cn("rounded text-accent underline underline-offset-2", focusRing)}
            >
              Evidence report
            </Link>
            , which rebuilds every layer from the file and compares.
          </p>
        </Section>

        <Section label="honest status" title="Proven means proven">
          <p className="max-w-[64ch] text-body text-ink-muted">
            The product never lets a claim outrun its evidence. A policy is deployed only when its
            IR matches the running server; a domain is proven only when a prover exhausted it; an
            attestation is carried only when the document behind it verifies; and a change to the
            policy register takes two different people, which the database enforces, not a
            convention.
          </p>
        </Section>

        {/*
          A sibling of the sections above rather than a child of one: it brings its own label and
          its own heading, and the page's `gap-10` spaces it like the rest. Same words as the
          landing, from the same module, because somebody sent here to find out how to get in
          should not find a shorter answer than the page that sent them.
        */}
        <section>
          <GettingAccess surface="docs" />
        </section>
      </main>

      <footer className="border-t border-line px-5 py-7 text-sm text-ink-soft sm:px-8 lg:px-10">
        <div className="mx-auto flex max-w-[860px] flex-wrap items-center justify-between gap-4">
          <span>evorra · self-hosted policy to MCP security platform</span>
          <Link href="/" className={cn("rounded font-medium text-accent", focusRing)}>
            Home
          </Link>
        </div>
      </footer>
    </div>
  );
}

function Section({
  label,
  title,
  children,
}: {
  readonly label: string;
  readonly title: string;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <section>
      <MonoLabel>{label}</MonoLabel>
      <h2 className="mt-3 mb-4 font-display text-h2 font-bold text-ink-strong">{title}</h2>
      {children}
    </section>
  );
}

function Bullet({ children }: { readonly children: ReactNode }): JSX.Element {
  return (
    <li className="flex gap-2.5">
      <span aria-hidden="true" className="mt-2 size-1.5 shrink-0 rounded-full bg-accent" />
      <span>{children}</span>
    </li>
  );
}

function Tone({ children }: { readonly children: ReactNode }): JSX.Element {
  return <span className="font-mono text-sm text-accent">{children}</span>;
}

const STEPS: readonly { readonly n: string; readonly title: string; readonly body: string }[] = [
  { n: "01", title: "Write the rule", body: "One sentence from your security team." },
  {
    n: "02",
    title: "Compile to Cedar",
    body: "A model proposes; the compiler verifies and rejects anything it cannot prove.",
  },
  {
    n: "03",
    title: "Lower to four layers",
    body: "Policy, database, network and data flow, all from one representation.",
  },
  {
    n: "04",
    title: "Attack it",
    body: "Twenty attacks run against the real server before deploy.",
  },
  {
    n: "05",
    title: "Sign the evidence",
    body: "A passport a regulator checks offline, without trusting the system that made it.",
  },
];

const ARTIFACTS: readonly { readonly prefix: string; readonly what: string }[] = [
  { prefix: "mcpshield-evidence/passport-v1", what: "the Evidence Passport" },
  { prefix: "mcpshield-evidence/tool-manifest-v1", what: "the signed executor manifest" },
  { prefix: "mcpshield-audit/checkpoint-v1", what: "a signed anchor of the audit chain" },
  { prefix: "mcpshield-evidence/policy-version-v1", what: "an approved policy version" },
];
