import type { IdentityVerifier } from "@mcpshield/identity";
import { type Database, tenantApplications } from "@mcpshield/db";
import { eq } from "drizzle-orm";

import { openApplicationStatusToken } from "./application-status-token";
import { INVALID_VIEW, statusView, UNAVAILABLE_VIEW, type StatusView } from "./apply-status-view";

/**
 * Reading one application for the public status page.
 *
 * In this order, and never further than the step before allowed:
 * 1. no verifier, which is to say no operator session key on this deployment, means no link can be
 *    told from a forgery, so nothing is read;
 * 2. the token is opened; one that is forged, minted for another step or malformed reads nothing;
 * 3. no database means nothing to read;
 * 4. one row is read by the id the token named, through `evorra_status`, which can see the eight
 *    columns the page shows and nothing else;
 * 5. the row becomes a status.
 *
 * Never throws: a register that does not answer is `unavailable`, which the page says plainly.
 * Nothing is logged on any path, because the organization and the reference are in every row.
 */

export type StatusDeps = Readonly<{
  verifier: IdentityVerifier | undefined;
  /** The `evorra_status` handle, `statusDatabase(url)`; `undefined` when no database is set. */
  db: Database | undefined;
}>;

export async function loadApplicationStatus(token: unknown, deps: StatusDeps): Promise<StatusView> {
  if (deps.verifier === undefined) {
    return INVALID_VIEW;
  }
  const opened = openApplicationStatusToken({ token, verifier: deps.verifier });
  if (!opened.ok || deps.db === undefined) {
    return INVALID_VIEW;
  }
  try {
    const [row] = await deps.db
      .select({
        id: tenantApplications.id,
        state: tenantApplications.state,
        decisionOutcome: tenantApplications.decisionOutcome,
        provisionedWorkspaceId: tenantApplications.provisionedWorkspaceId,
        requestedWorkspaceSlug: tenantApplications.requestedWorkspaceSlug,
        orgLegalName: tenantApplications.orgLegalName,
        createdAt: tenantApplications.createdAt,
        decidedAt: tenantApplications.decidedAt,
      })
      .from(tenantApplications)
      .where(eq(tenantApplications.id, opened.applicationId))
      .limit(1);
    return statusView(row);
  } catch {
    return UNAVAILABLE_VIEW;
  }
}
