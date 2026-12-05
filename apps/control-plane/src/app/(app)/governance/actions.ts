"use server";

import { revalidatePath } from "next/cache";

import { readDatabaseConfig } from "@/env";
import { createGovernance, type ApproveOutcome } from "@/lib/governance";
import { readSession } from "@/lib/session";

/**
 * The Server Action of the governance screen.
 *
 * It is a POST endpoint, and this build of Next has no middleware in front of one, so the role is
 * checked inside the action and not by the page that rendered the button. A reviewer who finds the
 * action id in the client bundle of a screen they can load reaches the same gate.
 *
 * Inviting somebody used to be the second action here. It belongs beside the list of open
 * invitations and the members it creates, so it and the two writes that go with it live on
 * `/team`, which is admin-only as a whole.
 */

export type ApproveState = { readonly status: "idle" } | ApproveOutcome;

function governance(): ReturnType<typeof createGovernance> {
  return createGovernance({ readSession, database: readDatabaseConfig(process.env) });
}

/**
 * The version number out of the form.
 *
 * Only the spelling the register uses, as `parseVersionNumber` accepts it on the detail route: a
 * leading zero or a decimal point is either a second spelling of one version or no version, and an
 * action that accepted several would let two presses that look different hit one row.
 */
function versionNumberOf(formData: FormData): number | undefined {
  const raw = formData.get("versionNumber");
  if (typeof raw !== "string" || !/^[1-9][0-9]{0,15}$/.test(raw)) {
    return undefined;
  }
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

export async function approvePolicyVersion(
  _previous: ApproveState,
  formData: FormData,
): Promise<ApproveState> {
  const outcome = await governance().approve(versionNumberOf(formData));
  // The register changed, so the list has to be read again: the row this press approved is the
  // one the operator is looking at, and leaving it pending would be the screen disagreeing with
  // the database it just wrote to.
  if (outcome.status === "approved" || outcome.status === "unlogged") {
    revalidatePath("/governance");
  }
  return outcome;
}
