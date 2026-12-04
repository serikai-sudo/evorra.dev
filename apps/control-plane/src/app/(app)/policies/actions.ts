"use server";

import { redirect } from "next/navigation";

import { readDatabaseConfig } from "@/env";
import { proposeSamplePolicy as decide, type ProposeOutcome } from "@/lib/propose";
import { readSession } from "@/lib/session";

/** What the button shows after a press. `recorded` is absent: the action redirects on it. */
export type ProposeSampleState =
  | { readonly status: "idle" }
  | Exclude<ProposeOutcome, { readonly status: "recorded" }>;

/**
 * "Propose the built-in sample policy": one press, no rule to type and no model to connect.
 *
 * The register was unreachable on a deployment with no language model, so there was never a
 * pending version for a second operator to approve. This writes one from the policy this build
 * already contains — the same policy the live endpoint enforces — through the same proposer, the
 * same role gate and the same audit entry as the composer's button.
 *
 * It deploys nothing and signs nothing: the row is written with no approver, no instant and no
 * signature, which is what makes it something a second operator can sign off on `/governance`.
 *
 * Takes nothing. `useActionState` hands an action the previous state and the submitted form, and
 * this press carries neither: the rule is the built-in one and the author is the session. A
 * narrower signature is still what the hook accepts, and declaring parameters only to ignore them
 * would suggest the press can be steered from the page.
 *
 * The decision is in `@/lib/propose`; this is the wiring a request provides.
 */
export async function proposeSamplePolicy(): Promise<ProposeSampleState> {
  const outcome = await decide({
    readSession,
    database: readDatabaseConfig(process.env),
  });
  if (outcome.status === "recorded") {
    // Straight to the version this press created: its state, its rule and its four-eyes facts are
    // on that screen, and sending the operator back to the list would hide what just happened.
    redirect(`/policies/${String(outcome.versionNumber)}`);
  }
  return outcome;
}
