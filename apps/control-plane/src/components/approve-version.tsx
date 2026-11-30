"use client";

import { StatusPill } from "@mcpshield/ui/components/status-pill";
import { useActionState, type JSX } from "react";

import { approvePolicyVersion, type ApproveState } from "@/app/(app)/governance/actions";

/**
 * "Approve" on one pending version: the second pair of eyes.
 *
 * One island per row, each with its own state, because two rows must not share an answer. The
 * version number travels in a hidden field and is parsed again on the server; the button is a
 * convenience, not the authority.
 *
 * Every outcome is said plainly, including the two that mean the register changed and something
 * else did not: `unlogged` is an approval the audit chain refused to record, which is the one
 * thing the chain exists to prevent, and `unconfirmed` is a write with no answer, where pressing
 * again would be guessing.
 */

const IDLE: ApproveState = { status: "idle" };

const TEXT: Readonly<Record<Exclude<ApproveState["status"], "idle">, string>> = {
  approved: "Approved and signed.",
  unlogged: "Approved and signed, and the audit chain did not record it. Report this.",
  forbidden: "Your role may read the register but not approve.",
  invalid: "That is not a version number this register uses.",
  not_found: "The register has no such version.",
  already_approved: "Somebody has already approved it. An approval is final.",
  self_approval: "You proposed this version, so you cannot be its second pair of eyes.",
  inactive: "The register no longer lists your account as active. Nothing was written.",
  unsigned: "No usable signing key on this deployment, so nothing was signed or written.",
  rejected: "The register refused the approval. Nothing was written.",
  unconfirmed: "The write did not answer. Read the register before pressing again.",
  unavailable: "The register is unavailable. Nothing was written.",
};

const TONE: Readonly<Record<Exclude<ApproveState["status"], "idle">, "ok" | "warn" | "err">> = {
  approved: "ok",
  unlogged: "warn",
  forbidden: "err",
  invalid: "err",
  not_found: "err",
  already_approved: "warn",
  self_approval: "warn",
  inactive: "err",
  unsigned: "err",
  rejected: "err",
  unconfirmed: "warn",
  unavailable: "err",
};

export function ApproveVersion({ versionNumber }: { readonly versionNumber: number }): JSX.Element {
  const [state, action, pending] = useActionState(approvePolicyVersion, IDLE);
  return (
    <form action={action} className="flex flex-col items-end gap-2">
      <input type="hidden" name="versionNumber" value={versionNumber} />
      <button
        type="submit"
        disabled={pending || state.status === "approved"}
        aria-busy={pending}
        data-testid="approve-button"
        className="cursor-pointer rounded-lg bg-accent px-3.5 py-2 text-[12.5px] font-semibold text-beige-surface hover:bg-accent-strong disabled:cursor-default disabled:opacity-60"
      >
        {pending ? "Signing…" : "Approve"}
      </button>
      {state.status === "idle" ? null : (
        <div data-testid="approve-result" className="flex flex-col items-end gap-1.5">
          <StatusPill tone={TONE[state.status]}>{state.status.replace(/_/gu, " ")}</StatusPill>
          <p className="max-w-[34ch] text-right text-[12.5px] leading-snug text-ink-muted">
            {TEXT[state.status]}
          </p>
        </div>
      )}
    </form>
  );
}
