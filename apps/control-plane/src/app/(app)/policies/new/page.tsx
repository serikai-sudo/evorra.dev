import { workspacePage } from "@/lib/workspace-request";
import { SourceBadge } from "@mcpshield/ui/components/badge";
import { Card } from "@mcpshield/ui/components/card";
import { MonoLabel } from "@mcpshield/ui/components/mono-label";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { cn } from "@mcpshield/ui/lib/utils";
import type { Metadata } from "next";
import { forbidden } from "next/navigation";
import type { JSX, ReactNode } from "react";

import { ScreenHeader } from "@/components/app-shell";
import { PolicyComposer } from "@/components/policy-composer";
import { getBackend } from "@/lib/backend";
import { MAX_REQUIREMENT_LENGTH } from "@/lib/compile";
import type { Vocabulary } from "@/lib/fixtures";
import { SAMPLE_REQUIREMENT } from "@/lib/fixtures";
import { hasRole, readSession } from "@/lib/session";

export const metadata: Metadata = { title: "Write a policy" };

/** The session and the model configuration are read per request, never at build time. */
export const dynamic = "force-dynamic";

function Group({
  title,
  count,
  children,
}: {
  readonly title: string;
  readonly count: number;
  readonly children: ReactNode;
}): JSX.Element {
  return (
    <div>
      <div className="mb-1.5 text-label font-semibold text-ink-soft uppercase">
        {title} · {count}
      </div>
      {children}
    </div>
  );
}

/**
 * The names the compiler accepts.
 *
 * This is not a sample. `compilerContext` is built from this very vocabulary, so a word that is
 * missing here is a word the compiler will refuse, and the panel is the only place an operator
 * can see that before writing. It is built into the application rather than read from a backend
 * because no tool registry exists yet, and the badge says so instead of implying a source.
 */
function VocabularyPanel({ vocabulary }: { readonly vocabulary: Vocabulary }): JSX.Element {
  const moreBranches = vocabulary.branches.total - vocabulary.branches.named.length;
  return (
    <aside aria-label="Your vocabulary" data-testid="vocabulary">
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <MonoLabel>Your vocabulary</MonoLabel>
          <SourceBadge
            source="demo"
            note="Built into this build of the application. There is no tool registry to read it from yet."
          />
        </div>
        <p className="mt-2 mb-4 text-sm text-ink-muted">
          The actions, roles and places this deployment compiles against. A rule that mentions
          anything else comes back as a question, never as a guess.
        </p>
        <div className="flex flex-col gap-4">
          <Group title="Actions" count={vocabulary.actions.length}>
            <ul className="flex flex-col gap-1">
              {vocabulary.actions.map((action) => (
                <li key={action.id} className="text-sm text-ink-strong">
                  {action.label} <span className="font-mono text-sm text-ink-dim">{action.id}</span>
                </li>
              ))}
            </ul>
          </Group>

          <Group title="Roles" count={vocabulary.roles.length}>
            <ul className="flex flex-wrap gap-x-3 gap-y-1">
              {vocabulary.roles.map((role) => (
                <li key={role.id} className="text-sm text-ink-strong">
                  {role.label}
                </li>
              ))}
            </ul>
          </Group>

          <Group title="Branches" count={vocabulary.branches.total}>
            <p className="text-sm text-ink-strong">
              {vocabulary.branches.named.map((branch) => branch.label).join(" · ")}
              {moreBranches > 0 ? (
                <>
                  {" · "}
                  <span className="text-ink-dim">+{moreBranches} more</span>
                </>
              ) : null}
            </p>
          </Group>

          <Group title="Data sensitivity" count={vocabulary.dataClasses.length}>
            <ul className="flex flex-col gap-1">
              {vocabulary.dataClasses.map((dataClass) => (
                <li
                  key={dataClass.id}
                  className={cn(
                    "text-sm",
                    dataClass.sensitive ? "font-medium text-err-fg" : "text-ink-strong",
                  )}
                >
                  {dataClass.label}
                </li>
              ))}
            </ul>
          </Group>
        </div>

        <p className="mt-5 border-t border-line-soft pt-4 text-sm text-ink-muted">
          <b className="font-semibold text-ink-strong">Default is no.</b> Nothing is allowed unless
          a rule allows it. If two rules contradict, or something is unclear, you get a question.
        </p>
      </Card>
    </aside>
  );
}

async function NewPolicyPage(): Promise<JSX.Element> {
  const state = await readSession();
  // A reviewer has no business on a screen whose only purpose is to change the register. The
  // layout already keeps the link out of their navigation; this keeps the URL out of their reach,
  // with a 403 that says what their role can do rather than a 404 that pretends the screen is
  // not there.
  if (state.kind !== "signed_in" || !hasRole(state.session, "operator")) {
    forbidden();
  }
  const vocabulary = getBackend().vocabulary().data;

  return (
    <>
      <ScreenHeader
        title="Write a policy"
        subtitle="Describe the rule the way you would in a security memo. It is compiled, attacked, and only then recorded."
        back={{ label: "Policies", href: "/policies" }}
        actions={<StatusPill tone="accent">deny by default</StatusPill>}
      />
      <div className="px-5 py-6 sm:px-8 lg:px-10 lg:py-8">
        <PolicyComposer
          sampleRequirement={SAMPLE_REQUIREMENT}
          maxLength={MAX_REQUIREMENT_LENGTH}
          vocabulary={<VocabularyPanel vocabulary={vocabulary} />}
        />
      </div>
    </>
  );
}

export default workspacePage(NewPolicyPage);
