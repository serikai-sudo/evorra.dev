import { buttonClassName } from "@mcpshield/ui/components/button";
import { Card } from "@mcpshield/ui/components/card";
import { CosmosPanel } from "@mcpshield/ui/components/cosmos-panel";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { VerifySlab, type VerifyLine } from "@mcpshield/ui/components/verify-slab";
import { cn, focusRing } from "@mcpshield/ui/lib/utils";
import Link from "next/link";
import type { JSX } from "react";

import { GettingAccess } from "@/components/getting-access";
import { BrandMark } from "@/components/nav-icons";

/**
 * The public page. Everything on it is a claim about the product, so nothing on it reads a live
 * deployment: the verify slab below carries example output and says so on its own face. A page
 * that printed a real verdict for a visitor with no account would be printing it for a server
 * they cannot check.
 */

const STEPS: readonly { readonly n: string; readonly title: string; readonly body: string }[] = [
  {
    n: "01",
    title: "Write the rule",
    body: "One sentence from your security team, in the words they already use.",
  },
  {
    n: "02",
    title: "Compile to Cedar",
    body: "A model proposes; the compiler verifies and rejects anything it cannot prove.",
  },
  {
    n: "03",
    title: "Lower to four layers",
    body: "Policy, database, network and data flow, all derived from one representation.",
  },
  {
    n: "04",
    title: "Attack it",
    body: "Twenty attacks run against the real server before it may be deployed.",
  },
  {
    n: "05",
    title: "Sign the evidence",
    body: "A passport a regulator checks offline, without trusting the system that made it.",
  },
];

const DEMO_LINES: readonly VerifyLine[] = [
  { label: "signature", status: "ok", detail: "ed25519 · key 8f2c41ab" },
  { label: "ir address", status: "ok", detail: "ir-4d9e07c1" },
  { label: "four layers", status: "ok", detail: "cedar · db · network · flow" },
  { label: "cross-layer", status: "ok", detail: "consistent · fully enforced" },
  { label: "20 attacks", status: "ok", detail: "20/20 defeated · 0 vacuous" },
  { label: "nested sigs", status: "ok", detail: "tool-manifest · checkpoint" },
  { label: "coverage map", status: "ok", detail: "4 proven · 4 enforced · 17 open" },
  { label: "honest-status", status: "ok", detail: 'no false "proven"' },
];

const PROOFS: readonly { readonly title: string; readonly body: string }[] = [
  {
    title: "Deny by default",
    body: "No rule permits it, so it does not happen. There is no mode where that is relaxed.",
  },
  {
    title: "Every call is in one chain",
    body: "An agent's tool call and an operator's approval sit in the same log, in order.",
  },
  {
    title: "Four eyes in the schema",
    body: "The database refuses a policy version whose author approved it. Not a convention.",
  },
  {
    title: "Proven means proven",
    body: "Only domains with a method a prover can exhaust may say so. The rest say what they are.",
  },
];

/** A text link in the public header and footer: the base focus rule draws the ring. */
const TEXT_LINK = cn("rounded text-sm text-ink-muted hover:text-ink", focusRing);

export default function LandingPage(): JSX.Element {
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between gap-4 px-5 py-5 sm:px-8 lg:px-10 lg:py-6">
        <div className="flex items-center gap-2.5">
          <BrandMark size={24} />
          <span className="font-display text-h3 font-bold text-ink-strong">evorra</span>
        </div>
        <nav aria-label="Main" className="flex items-center gap-5 sm:gap-7">
          {/* Anchors to sections on this page, not links to protected routes that would bounce a
              visitor to sign in. Docs is the one real page a visitor can open. */}
          <a href="#platform" className={cn(TEXT_LINK, "hidden sm:inline")}>
            Platform
          </a>
          <a href="#evidence" className={cn(TEXT_LINK, "hidden sm:inline")}>
            Evidence
          </a>
          <a href="#agents" className={cn(TEXT_LINK, "hidden sm:inline")}>
            Agents
          </a>
          <a href="#access" className={cn(TEXT_LINK, "hidden sm:inline")}>
            Access
          </a>
          <Link href="/docs" className={TEXT_LINK}>
            Docs
          </Link>
          <Link href="/signin" className={buttonClassName({ size: "sm" })}>
            Sign in
          </Link>
        </nav>
      </header>

      <main className="flex-1 px-5 pb-16 sm:px-8 lg:px-10">
        <CosmosPanel className="px-5 py-12 sm:px-10 sm:py-16 md:px-16 md:py-20">
          <MonoLabel tone="cosmos">self-hosted · air-gapped</MonoLabel>
          <h1 className="mt-5 max-w-[20ch] font-display text-display font-bold md:text-hero">
            Prove it, do not promise it.
          </h1>
          <p className="mt-6 max-w-[58ch] text-body-lg text-cosmos-text-muted">
            Turn a security rule written in plain language into an MCP server that cannot break it,
            then hand your regulator a signed file they can check without trusting you.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link href="/signin" className={buttonClassName()}>
              Sign in
            </Link>
            <Link
              href="/docs"
              className={cn(
                buttonClassName({ variant: "secondary" }),
                "border-cosmos-line bg-transparent text-cosmos-text hover:border-cosmos-star hover:text-cosmos-text",
              )}
            >
              Read the docs
            </Link>
          </div>
        </CosmosPanel>

        <section id="platform" className="mt-16 scroll-mt-10">
          <MonoLabel>from a sentence to a server</MonoLabel>
          <div className="mt-5 grid gap-4 sm:grid-cols-2 md:grid-cols-5">
            {STEPS.map((step) => (
              <Card key={step.n} className="px-5 py-5">
                <div className="font-mono text-label text-accent">{step.n}</div>
                <h3 className="mt-2.5 font-display text-body-lg font-semibold text-ink-strong">
                  {step.title}
                </h3>
                <p className="mt-2 text-sm text-ink-muted">{step.body}</p>
              </Card>
            ))}
          </div>
        </section>

        <section id="evidence" className="mt-16 grid scroll-mt-10 gap-8 lg:grid-cols-[1fr_1.1fr]">
          <div>
            <MonoLabel>evidence passport</MonoLabel>
            <h2 className="mt-4 max-w-[18ch] font-display text-display font-bold text-ink-strong">
              One file, checked offline
            </h2>
            <p className="mt-4 max-w-[54ch] text-body-lg text-ink-muted">
              The passport carries the rule, the compiled policy, the four layers, the attack run
              and the coverage map. A verifier rebuilds all of it from the file and compares, so a
              passport that was edited does not merely disagree with itself, it fails its signature.
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              <StatusPill tone="ok">signature verified</StatusPill>
              <StatusPill tone="accent">4 signed artifacts</StatusPill>
            </div>
          </div>
          <VerifySlab lines={DEMO_LINES} verdict="VALID" mode="demo" />
        </section>

        <section className="mt-16">
          <MonoLabel>what holds</MonoLabel>
          <div className="mt-5 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {PROOFS.map((proof) => (
              <Card key={proof.title} className="px-5 py-5">
                <h3 className="font-display text-body-lg font-semibold text-ink-strong">
                  {proof.title}
                </h3>
                <p className="mt-2 text-sm text-ink-muted">{proof.body}</p>
              </Card>
            ))}
          </div>
        </section>

        <section id="agents" className="mt-16 scroll-mt-10">
          <CosmosPanel className="px-5 py-10 sm:px-10 sm:py-14 md:px-14">
            <MonoLabel tone="cosmos">agents · next milestone</MonoLabel>
            <h2 className="mt-5 max-w-[20ch] font-display text-h1 font-bold md:text-display">
              The same enforcement, for agents you build
            </h2>
            <p className="mt-5 max-w-[60ch] text-body-lg text-cosmos-text-muted">
              The eight workspace tables are in place and tenant-isolated: the database refuses a
              conversation in one workspace that points at an agent in another. The loop that turns
              a message into an audited decision is the next step, over the same policy engine, the
              same signed manifest and the same audit chain the bank server already runs on.
            </p>
          </CosmosPanel>
        </section>

        <section id="access" className="mt-16 scroll-mt-10">
          <GettingAccess surface="landing" />
        </section>

        <section className="mt-16">
          <div className="flex flex-col items-start justify-between gap-5 rounded-2xl border border-line bg-surface px-5 py-7 shadow-sm sm:px-8 sm:py-9 md:flex-row md:items-center">
            <div>
              <h2 className="font-display text-h1 font-bold text-ink-strong">
                Prove it, do not promise it.
              </h2>
              <p className="mt-2 max-w-[52ch] text-body-lg text-ink-muted">
                Self-hosted, air-gapped, and built so every claim carries the evidence a regulator
                can check for themselves.
              </p>
            </div>
            <div className="flex shrink-0 flex-wrap gap-3">
              <Link href="/signin" className={buttonClassName()}>
                Sign in
              </Link>
              <Link href="/docs" className={buttonClassName({ variant: "secondary" })}>
                Read the docs
              </Link>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-line px-5 py-7 text-sm text-ink-soft sm:px-8 lg:px-10">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <span>evorra · self-hosted policy to MCP security platform</span>
          <Link href="/signin" className={cn("rounded font-medium text-accent", focusRing)}>
            Sign in
          </Link>
        </div>
      </footer>
    </div>
  );
}
