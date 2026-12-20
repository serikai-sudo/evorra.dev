import { totpEnrollmentUri } from "@mcpshield/identity";
import type { Metadata } from "next";
import type { JSX } from "react";

import { ApplyStatusBody, type SeatDisplay } from "@/components/apply-status-body";
import { ApplyStatusPanel } from "@/components/apply-status-panel";
import { AuthFrame } from "@/components/auth-frame";
import { DEFAULT_FOUNDER_WINDOW_MS, readDatabaseConfig, readFounderWindowMs } from "@/env";
import { loadApplicationStatus } from "@/lib/application-status";
import { founderDatabase, statusDatabase } from "@/lib/backend";
import { CLAIM_ISSUER, groupedSeed } from "@/lib/claim-view";
import { loadFounderSeat } from "@/lib/founder-seat";
import { getOperatorAuth } from "@/lib/operator-auth";
import { encodeQrMatrix } from "@/lib/qr-encode";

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
  const seat = view.kind === "approved_ready" ? await founderSeat(token) : undefined;
  return (
    <AuthFrame width="wide" panel={<ApplyStatusPanel view={view} />}>
      <ApplyStatusBody view={view} seat={seat} />
    </AuthFrame>
  );
}

/**
 * The founder seat under an approved, ready workspace: a form when the seat is open, otherwise one
 * sentence saying why not. The URI and the QR modules are built here, on the server, as on the
 * claim page: the helper that assembles `otpauth://` and the encoder stay out of the browser.
 */
async function founderSeat(token: string): Promise<SeatDisplay> {
  const auth = getOperatorAuth();
  const database = readDatabaseConfig(process.env);
  const window = readFounderWindowMs(process.env);
  const seat = await loadFounderSeat(token, {
    signer: auth.ok ? auth.signer : undefined,
    verifier: auth.ok ? auth.verifier : undefined,
    db: database.kind === "present" ? founderDatabase(database.value) : undefined,
    windowMs:
      window.kind === "invalid"
        ? undefined
        : window.kind === "present"
          ? window.value
          : DEFAULT_FOUNDER_WINDOW_MS,
    clock: Date.now,
  });
  if (seat.kind !== "open") {
    return { kind: seat.kind };
  }
  const uri = totpEnrollmentUri({
    issuer: CLAIM_ISSUER,
    account: seat.workspaceId,
    secretBase32: seat.secret,
  });
  return {
    kind: "open",
    token,
    seed: {
      envelope: seat.envelope,
      grouped: groupedSeed(seat.secret),
      secret: seat.secret,
      uri,
      qr: encodeQrMatrix(uri),
    },
  };
}
