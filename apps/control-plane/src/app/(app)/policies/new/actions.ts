"use server";

import { redirect } from "next/navigation";

import { readDatabaseConfig } from "@/env";
import { getPolicyChecker, parseRequirement, type CheckState } from "@/lib/compile";
import { createPolicyProposer, policyAuthor, type ProposeOutcome } from "@/lib/propose";
import { readSession } from "@/lib/session";

/**
 * "Check and build": compile the rule and attack the result. Never throws.
 *
 * Gated, although it writes nothing. One run is a compile plus the twenty-attack corpus, around a
 * minute of CPU, and `getPolicyChecker()` serves one at a time for the whole process: an
 * unauthorised caller in a loop would hold that single slot and every operator's check and
 * proposal would come back busy. It also answers with the compiler's codes and questions, which
 * is exactly what the role gate on proposing is there to withhold.
 *
 * The refusal is `unavailable`, the state this screen already has for a builder it cannot use.
 * A caller who is not allowed to compile learns nothing from the answer.
 */
export async function compileRequirement(
  _previous: CheckState,
  formData: FormData,
): Promise<CheckState> {
  if ((await policyAuthor(readSession)) === undefined) {
    return { status: "unavailable" };
  }
  return getPolicyChecker().check(formData);
}

/** What the composer shows after a press. `recorded` is absent: the action redirects on it. */
export type ProposeState =
  { readonly status: "idle" } | Exclude<ProposeOutcome, { readonly status: "recorded" }>;

/**
 * "Propose this policy": records the rule as a pending version of the bank's policy register.
 *
 * It deploys nothing. The author is the operator pressing the button and the schema refuses an
 * approver equal to the author, so the row is written with no approver, no instant and no
 * signature; the live server keeps serving the policy it already has. A second operator signs it
 * off on the governance screen, and only that act produces a signature.
 *
 * The decision is in `@/lib/propose`; this is the wiring a request provides.
 */
export async function proposePolicy(
  _previous: ProposeState,
  formData: FormData,
): Promise<ProposeState> {
  const outcome = await createPolicyProposer({
    readSession,
    database: readDatabaseConfig(process.env),
    check: (data) => getPolicyChecker().check(data),
    parseRequirement,
  }).propose(formData);
  if (outcome.status === "recorded") {
    // The new row is at the top of the register, and the list is where its state is shown.
    redirect("/policies");
  }
  return outcome;
}
