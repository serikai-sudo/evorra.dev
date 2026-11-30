"use client";

import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { verifyAuditLog } from "@/app/(app)/servers/[id]/actions";
import type { AuditVerifyState } from "@/lib/backend";

/**
 * "Verify the log now": runs the real `verifyAuditChain` over the whole chain.
 *
 * The result comes back as action state, never via the URL, so a link cannot fake a "nothing
 * tampered". It says nothing before the first press, and an empty chain reads as empty rather than
 * as verified: nothing was checked, so nothing is claimed.
 */

const IDLE: AuditVerifyState = { status: "idle" };

function VerifyButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      aria-busy={pending}
      data-testid="verify-button"
      className="w-full cursor-pointer rounded-lg bg-accent px-4 py-2.5 text-[13px] font-semibold text-beige-surface hover:bg-accent-strong disabled:cursor-default disabled:opacity-70"
    >
      {pending ? "Checking every entry…" : "Verify the log now"}
    </button>
  );
}

function Outcome({ state }: { readonly state: AuditVerifyState }): JSX.Element {
  switch (state.status) {
    case "idle":
      return <span className="text-ink-muted">Not checked yet</span>;
    // `demo` is unreachable since phase 5: with no database the loader answers unavailable, and
    // the status is kept only because the backend type still declares it.
    case "demo":
    case "unavailable":
      return <span className="text-err-fg">The audit log is unavailable</span>;
    case "empty":
      return <span className="text-ink-muted">Checked just now · no entries to verify yet</span>;
    case "verified":
      return (
        <span className="inline-flex items-center gap-2">
          <StatusPill tone="ok">nothing tampered</StatusPill>
          <span className="text-ink-muted">{state.entries} entries</span>
        </span>
      );
    case "tampered":
      return (
        <span className="inline-flex items-center gap-2">
          <StatusPill tone="err">tampered</StatusPill>
          <span className="text-err-fg">
            {state.entry === undefined ? "the chain does not check out" : `at entry ${state.entry}`}
          </span>
        </span>
      );
  }
}

export function AuditVerify(): JSX.Element {
  const [state, verify] = useActionState(verifyAuditLog, IDLE);
  return (
    <form action={verify}>
      <VerifyButton />
      <div role="status" data-testid="verify-outcome" className="mt-2.5 text-center text-[12px]">
        <Outcome state={state} />
      </div>
    </form>
  );
}
