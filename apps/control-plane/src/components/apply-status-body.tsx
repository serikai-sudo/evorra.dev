import { Alert } from "@mcpshield/ui/components/alert";
import { Fact, Facts } from "@mcpshield/ui/components/facts";
import { StatusPill } from "@mcpshield/ui/components/status-pill";
import type { JSX, ReactNode } from "react";

import {
  APPROVER,
  INVALID_BODY,
  INVITATION_NOTE,
  NOT_APPROVED_BODY,
  PROVISIONING_LEAD,
  PROVISIONING_TAIL,
  READY_TAIL,
  SIGNED_LINK_NOTE,
  STATUS_BADGE,
  STATUS_HEADING,
  UNAVAILABLE_BODY,
  UNDER_REVIEW_BODY,
  workspaceAddress,
  type StatusView,
} from "@/lib/apply-status-view";
import { utcInstant } from "@/lib/instant";

/**
 * The right half of the status page: one status, said once. Exactly one `h1` on every path, so a
 * screen reader lands on the answer.
 *
 * `closed` and `invalid` render the same card on purpose: a page that told an archived application
 * from a forged link would reveal that the application existed.
 */

function LockIcon(): JSX.Element {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect x="5" y="11" width="14" height="9" rx="2" stroke="currentColor" strokeWidth="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" stroke="currentColor" strokeWidth="2" />
    </svg>
  );
}

function Heading({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return <h1 className="font-display text-h1 font-bold text-ink-strong">{children}</h1>;
}

function Lead({ children }: Readonly<{ children: ReactNode }>): JSX.Element {
  return <p className="max-w-[60ch] text-body-lg text-ink-muted">{children}</p>;
}

function SignedNote(): JSX.Element {
  return (
    <p className="flex items-start gap-2 text-sm text-ink-soft" data-testid="status-signed-note">
      <span className="mt-0.5 shrink-0">
        <LockIcon />
      </span>
      <span>{SIGNED_LINK_NOTE}</span>
    </p>
  );
}

function Address({ slug }: Readonly<{ slug: string }>): JSX.Element {
  return (
    <span className="font-mono text-accent-strong" data-testid="status-workspace">
      {workspaceAddress(slug)}
    </span>
  );
}

export function ApplyStatusBody({ view }: Readonly<{ view: StatusView }>): JSX.Element {
  if (view.kind === "invalid" || view.kind === "closed" || view.kind === "unavailable") {
    return (
      <section data-testid="status-view" data-kind={view.kind} className="flex flex-col gap-5">
        <span className="flex size-9 items-center justify-center rounded-full border border-line bg-surface-2 text-ink-muted">
          <LockIcon />
        </span>
        <Heading>{STATUS_HEADING[view.kind]}</Heading>
        <Alert tone={view.kind === "unavailable" ? "warn" : "info"}>
          {view.kind === "unavailable" ? UNAVAILABLE_BODY : INVALID_BODY}
        </Alert>
      </section>
    );
  }

  const badge = STATUS_BADGE[view.kind];
  return (
    <section data-testid="status-view" data-kind={view.kind} className="flex flex-col gap-6">
      <StatusPill tone={badge.tone} className="self-start">
        {badge.label}
      </StatusPill>
      <div className="flex flex-col gap-3">
        <Heading>{STATUS_HEADING[view.kind]}</Heading>
        {view.kind === "under_review" ? <Lead>{UNDER_REVIEW_BODY}</Lead> : null}
        {view.kind === "approved_provisioning" ? (
          <Lead>
            {PROVISIONING_LEAD[view.by]} Your workspace at <Address slug={view.slug} />{" "}
            {PROVISIONING_TAIL}
          </Lead>
        ) : null}
        {view.kind === "approved_ready" ? (
          <Lead>
            {APPROVER[view.by]} approved{" "}
            <strong className="font-semibold text-ink-strong">{view.organization}</strong>{" "}
            {READY_TAIL}
          </Lead>
        ) : null}
        {view.kind === "not_approved" ? <Lead>{NOT_APPROVED_BODY[view.by]}</Lead> : null}
      </div>

      <Facts layout="rows" className="max-w-[560px] rounded-xl border border-line px-4">
        {view.kind === "approved_ready" ? (
          <Fact label="Workspace" row mono>
            <Address slug={view.slug} />
          </Fact>
        ) : null}
        <Fact label="Organization" row>
          <span data-testid="status-organization">{view.organization}</span>
        </Fact>
        <Fact label="Reference" row mono>
          <span data-testid="status-reference">{view.reference}</span>
        </Fact>
        {view.kind === "under_review" ? null : (
          <Fact label="Decided" row>
            {utcInstant(view.decidedAt)}
          </Fact>
        )}
      </Facts>

      {view.kind === "approved_ready" ? (
        <Alert tone="info" className="max-w-[560px]">
          {INVITATION_NOTE}
        </Alert>
      ) : null}

      <SignedNote />
    </section>
  );
}
