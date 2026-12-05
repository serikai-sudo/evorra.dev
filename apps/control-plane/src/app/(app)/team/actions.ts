"use server";

import { randomBytes } from "node:crypto";

import { revalidatePath } from "next/cache";
import { headers } from "next/headers";

import { readDatabaseConfig, readInviteTtlMs } from "@/env";
import { sharedDatabase } from "@/lib/backend";
import { operatorAdmin } from "@/lib/governance";
import { createInvite, revokeInvite } from "@/lib/invite-link";
import { inviteLinkFor, type InviteRefusal, type InviteState } from "@/lib/invite-view";
import { readSession } from "@/lib/session";
import { deactivateMember } from "@/lib/team-register";
import {
  type DeactivateRefusal,
  type DeactivateState,
  type RevokeRefusal,
  type RevokeState,
} from "@/lib/team-view";

/**
 * The three Server Actions of the team screen: invite somebody, withdraw an invitation, and take a
 * member's access away.
 *
 * Each is a POST endpoint, and this build of Next has no middleware in front of one, so every one
 * of them asks `operatorAdmin` itself. The page hiding a control is not a check — an admin-only
 * screen means the controls are absent from everybody else's HTML, which is a different and weaker
 * statement than "the server refuses them". And the address each one acts as comes from the same
 * verified read that allowed the press, never from the form.
 *
 * The thinking is in `@/lib/invite-link` and `@/lib/team-register`, both of which can be tested
 * without a request. These three wire them to a form and tell the screen to read the register
 * again afterwards.
 */

function refusedInvite(code: InviteRefusal): InviteState {
  return Object.freeze({ status: "refused", code });
}

function refusedRevoke(code: RevokeRefusal): RevokeState {
  return Object.freeze({ status: "refused", code });
}

function refusedDeactivate(code: DeactivateRefusal): DeactivateState {
  return Object.freeze({ status: "refused", code });
}

/**
 * Where the link is shown. The origin comes from the request, which is to say from a header, so a
 * malformed one yields the path alone rather than a link that points somewhere unintended: an
 * admin who copies a link copies it to somebody who will type their password into it.
 */
async function requestOrigin(): Promise<string> {
  const header = await headers();
  const proto = header.get("x-forwarded-proto") === "https" ? "https" : "http";
  return `${proto}://${header.get("host") ?? ""}`;
}

/**
 * Inviting a member: the admin names an address and a role, and gets a link they can send once.
 *
 * Three gates. The screen is admin-only, so a weaker role never renders the form; this action asks
 * again; and `createInvite` re-reads the register under the chain lock, because a session says
 * `admin` for fifteen minutes whatever the register has since decided.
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
  revalidatePath("/team");
  // The token travels back in this state and nowhere else: it is not logged, not stored and not
  // re-readable, because the register keeps only its hash.
  return Object.freeze({
    status: "created",
    link: inviteLinkFor(await requestOrigin(), outcome.token),
    sub: outcome.sub,
    expiresAt: outcome.expiresAt.toISOString(),
  });
}

/**
 * Withdrawing an invitation nobody has used. It writes no audit entry, because no event type for
 * it exists; `revokeInvite` says why at length.
 */
export async function revokeInviteAction(
  _previous: RevokeState,
  formData: FormData,
): Promise<RevokeState> {
  const admin = await operatorAdmin(readSession);
  if (admin === undefined) {
    return refusedRevoke("forbidden");
  }
  const database = readDatabaseConfig(process.env);
  if (database.kind !== "present") {
    return refusedRevoke("unavailable");
  }
  const outcome = await revokeInvite(
    { db: sharedDatabase(database.value) },
    { actorRoles: [admin.role], inviteId: formData.get("inviteId") },
  );
  if (!outcome.ok) {
    return refusedRevoke(outcome.code);
  }
  revalidatePath("/team");
  return Object.freeze({ status: "revoked", sub: outcome.sub });
}

/**
 * Taking a member's access away. One transaction writes the row and the `operator_deactivated`
 * entry, or neither of them; the address acted as is the session's, so a form cannot name a
 * different actor than the one this gate verified.
 */
export async function deactivateMemberAction(
  _previous: DeactivateState,
  formData: FormData,
): Promise<DeactivateState> {
  const admin = await operatorAdmin(readSession);
  if (admin === undefined) {
    return refusedDeactivate("forbidden");
  }
  const database = readDatabaseConfig(process.env);
  if (database.kind !== "present") {
    return refusedDeactivate("unavailable");
  }
  const outcome = await deactivateMember(
    { db: sharedDatabase(database.value), clock: Date.now },
    { actorSub: admin.sub, actorRoles: [admin.role], sub: formData.get("sub") },
  );
  if (!outcome.ok) {
    return refusedDeactivate(outcome.code);
  }
  // The members list and the account tail both changed.
  revalidatePath("/team");
  return Object.freeze({ status: "deactivated", sub: outcome.sub });
}
