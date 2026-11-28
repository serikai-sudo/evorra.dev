"use server";

import { getBackend, type AuditVerifyState } from "@/lib/backend";

/**
 * "Verify the log now": re-checks the whole hash chain without trusting the database.
 * Takes no input: the previous state and all form fields are ignored.
 */
export async function verifyAuditLog(): Promise<AuditVerifyState> {
  return getBackend().verifyAudit();
}
