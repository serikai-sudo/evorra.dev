"use server";

import { revalidatePath } from "next/cache";

import { readDatabaseConfig } from "@/env";
import {
  createGovernance,
  type ApproveOutcome,
  type InviteOutcome,
  type OptionalSecrets,
} from "@/lib/governance";
import { getOperatorAuth } from "@/lib/operator-auth";
import { readSession } from "@/lib/session";

/**
 * The two Server Actions of the governance screen.
 *
 * Both are POST endpoints, and this build of Next has no middleware in front of one, so the role
 * is checked inside `createGovernance` and not by the page that rendered the button. A reviewer
 * who finds the action id in the client bundle of a screen they can load reaches the same gate.
 *
 * The thinking is in `@/lib/governance`, which can be tested without a request. These two wire it
 * to a form and tell the screen to re-read the register afterwards.
 */

export type ApproveState = { readonly status: "idle" } | ApproveOutcome;
export type InviteState = { readonly status: "idle" } | InviteOutcome;

/** The secrets port, or nothing: a deployment that cannot authenticate cannot create operators. */
function secrets(): OptionalSecrets {
  const auth = getOperatorAuth();
  return auth.ok ? { kind: "present", value: auth.secrets } : { kind: "absent" };
}

function governance(): ReturnType<typeof createGovernance> {
  return createGovernance({
    readSession,
    database: readDatabaseConfig(process.env),
    secrets: secrets(),
  });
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

/** The roles from the form, as checkboxes submit them: absent means none were ticked. */
function rolesOf(formData: FormData): readonly unknown[] {
  return formData.getAll("roles");
}

export async function inviteOperatorAction(
  _previous: InviteState,
  formData: FormData,
): Promise<InviteState> {
  const outcome = await governance().invite({
    email: formData.get("email"),
    roles: rolesOf(formData),
  });
  if (outcome.status === "created") {
    revalidatePath("/governance");
  }
  // The two secrets travel back in this state and nowhere else. They are not logged, not written
  // to a second table and not re-readable: the admin copies them now or creates another account.
  return outcome;
}
