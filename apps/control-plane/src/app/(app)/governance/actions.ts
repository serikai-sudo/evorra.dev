"use server";

import { randomBytes } from "node:crypto";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";

import { readDatabaseConfig, readInviteTtlMs } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import { createGovernance, operatorAdmin, type ApproveOutcome } from "@/lib/governance";
import { createInvite } from "@/lib/invite-link";
import { inviteLinkFor, type InviteRefusal, type InviteState } from "@/lib/invite-view";
import { readSession } from "@/lib/session";

/**
 * The two Server Actions of the governance screen.
 *
 * Both are POST endpoints, and this build of Next has no middleware in front of one, so the role
 * is checked inside the action and not by the page that rendered the button. A reviewer who finds
 * the action id in the client bundle of a screen they can load reaches the same gate.
 *
 * The approval's thinking is in `@/lib/governance`; the invitation's is in `@/lib/invite-link`.
 * Both can be tested without a request. These two wire them to a form and tell the screen to
 * re-read the register afterwards.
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

function refusedInvite(code: InviteRefusal): InviteState {
  return Object.freeze({ status: "refused", code });
}

/**
 * Where the link is shown. The origin comes from the request, so a console behind a proxy that
 * does not set `x-forwarded-proto` is read as plain `http` — `inviteLinkFor` refuses anything
 * that is not `https` or loopback and falls back to the path alone, rather than printing a link
 * that points somewhere an admin did not mean to send a colleague.
 */
async function requestOrigin(): Promise<string> {
  const header = await headers();
  const proto = header.get("x-forwarded-proto") === "https" ? "https" : "http";
  return `${proto}://${header.get("host") ?? ""}`;
}

/**
 * Inviting a member: the admin names an address and a role, and gets a link they can send once.
 *
 * Three gates, as everywhere on this screen. The page hides the panel from anyone below admin;
 * this action asks `operatorAdmin` again, because the panel being absent is not a check; and
 * `createInvite` re-reads the register under the chain lock, because a session says `admin` for
 * fifteen minutes whatever the register has since decided.
 */
export async function inviteMemberAction(
  _previous: InviteState,
  formData: FormData,
): Promise<InviteState> {
  const admin = await operatorAdmin(readSession);
  if (admin === undefined) {
    return refusedInvite("forbidden");
  }
  const database = readDatabaseConfig(process.env);
  const ttl = readInviteTtlMs(process.env);
  if (database.kind !== "present" || ttl.kind === "invalid") {
    // A lifetime that was set and cannot be read is not a reason to use the default: the window
    // is the whole exposure of a link nobody has used yet.
    return refusedInvite("unavailable");
  }
  const outcome = await createInvite(
    {
      db: sharedDatabase(database.value),
      clock: Date.now,
      random: randomBytes,
      ...(ttl.kind === "present" ? { ttlMs: ttl.value } : {}),
    },
    {
      actorSub: admin.sub,
      actorRoles: [admin.role],
      email: formData.get("email"),
      role: formData.get("role"),
    },
  );
  if (!outcome.ok) {
    return refusedInvite(outcome.code);
  }
  // The register holds a new row, so the list beside the panel is now out of date.
  revalidatePath("/governance");
  // The token travels back in this state and nowhere else: it is not logged, not stored and not
  // re-readable, because the register keeps only its hash.
  return Object.freeze({
    status: "created",
    link: inviteLinkFor(await requestOrigin(), outcome.token),
    sub: outcome.sub,
    expiresAt: outcome.expiresAt.toISOString(),
  });
}
