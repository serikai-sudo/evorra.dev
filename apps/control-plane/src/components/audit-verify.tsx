"use client";

import { useActionState, type JSX } from "react";
import { useFormStatus } from "react-dom";

import { verifyAuditLog } from "@/app/(app)/servers/[id]/actions";
import type { AuditVerifyState } from "@/lib/backend";

const IDLE: AuditVerifyState = { status: "idle" };

function VerifyButton(): JSX.Element {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      aria-busy={pending}
      className="w-full cursor-pointer rounded-full bg-swamp-500 p-3 text-[13px] font-medium text-beige-bg disabled:cursor-default disabled:opacity-70"
    >
      Verify the log now
    </button>
  );
}

function Outcome({
  state,
  demoLastChecked,
}: {
  readonly state: AuditVerifyState;
  readonly demoLastChecked: string | undefined;
}): JSX.Element {
  switch (state.status) {
    case "idle":
      return demoLastChecked === undefined ? (
        <>Not checked yet</>
      ) : (
        <>
          {demoLastChecked} · <span className="font-medium text-swamp-500">✓ nothing tampered</span>
        </>
      );
    case "demo":
      return <>Demo data · connect the audit database to verify a real log</>;
    case "unavailable":
      return <span className="font-medium text-brick-500">The audit log is unavailable</span>;
    case "verified":
      return (
        <>
          Checked just now · {state.entries} entries ·{" "}
          <span className="font-medium text-swamp-500">✓ nothing tampered</span>
        </>
      );
    case "empty":
      return <>Checked just now · no entries to verify yet</>;
    case "tampered":
      return (
        <span className="font-medium text-brick-500">
          Checked just now · ✗ tampered
          {state.entry === undefined ? "" : ` at entry ${state.entry}`}
        </span>
      );
  }
}

/**
 * "Verify the log now". The result comes back as action state, never via the URL, so a link
 * cannot fake a "nothing tampered". `demoLastChecked` is the design's demo line, shown only
 * while the page displays demo data.
 */
export function AuditVerify({
  demoLastChecked,
}: {
  readonly demoLastChecked: string | undefined;
}): JSX.Element {
  const [state, verify] = useActionState(verifyAuditLog, IDLE);
  return (
    <form action={verify}>
      <VerifyButton />
      <div role="status" className="mt-2.5 text-center text-[11px] text-ink-600">
        <Outcome state={state} demoLastChecked={demoLastChecked} />
      </div>
    </form>
  );
}
