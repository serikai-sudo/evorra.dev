"use server";

import { inWorkspace } from "@/lib/workspace-context";
import { readSession } from "@/lib/session";
import { getBackend, type AuditVerifyState } from "@/lib/backend";

/**
 * "Verify the log now": re-checks the whole hash chain without trusting the database.
 * Takes no input: the previous state and all form fields are ignored.
 */
export async function verifyAuditLog(): Promise<AuditVerifyState> {
  const state = await readSession();
  if (state.kind !== "signed_in") return { status: "unavailable" };
  return inWorkspace(state.session.workspaceId, () => getBackend().verifyAudit());
}
