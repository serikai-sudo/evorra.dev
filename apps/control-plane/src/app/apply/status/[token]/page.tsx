import type { Metadata } from "next";
import type { JSX } from "react";

import { ApplyStatusBody } from "@/components/apply-status-body";
import { ApplyStatusPanel } from "@/components/apply-status-panel";
import { AuthFrame } from "@/components/auth-frame";
import { readDatabaseConfig } from "@/env";
import { loadApplicationStatus } from "@/lib/application-status";
import { statusDatabase } from "@/lib/backend";
import { getOperatorAuth } from "@/lib/operator-auth";

export const metadata: Metadata = { title: "Application status" };

/**
 * The status of one application, by the signed link the submit screen handed out. Public: there
 * is no session and no gate, because the applicant has no account here. The token is the whole
 * credential and it opens one row.
 *
 * Rendered per request, and with no `loading.tsx` or Suspense on this segment: a fallback would
 * stream a 200 before the page had decided whether the link means anything, the trap `/claim`
 * documents.
 *
 * Fails closed to the "does not open an application" card: no operator key means no link can be
 * told from a forgery, and no database means nothing to read. Nothing is logged on any path.
 */
export const dynamic = "force-dynamic";

type Props = { readonly params: Promise<{ readonly token: string }> };

export default async function ApplicationStatusPage({ params }: Props): Promise<JSX.Element> {
  const { token } = await params;
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  const view = await loadApplicationStatus(token, {
    verifier: auth.ok ? auth.verifier : undefined,
    db: database.kind === "present" ? statusDatabase(database.value) : undefined,
  });
  return (
    <AuthFrame width="wide" panel={<ApplyStatusPanel view={view} />}>
      <ApplyStatusBody view={view} />
    </AuthFrame>
  );
}
