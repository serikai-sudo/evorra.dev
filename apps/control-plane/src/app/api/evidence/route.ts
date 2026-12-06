import { workspaceResponse } from "@/lib/workspace-request";
import { exportLivePassport } from "@/lib/live-passport";

/**
 * The one file a regulator takes away. It carries the requirement, its IR, the four lowered
 * layers, the cross-layer report, a real 20-attack run, the coverage of the 25 domains and the
 * signed documents that back the attestations it records — and `verifyPassport` checks every one
 * of those against the IR in the file, without trusting this deployment for any of it.
 *
 * It serves the document this process has, and never produces one. Producing a passport runs the
 * security gate against the live composition — seconds of CPU and a real attack corpus — and this
 * route has no authentication of its own, so a download must not be a way to spend that. An
 * operator asks for a fresh document on the evidence screen, where the role is checked; here the
 * bytes handed over are exactly the ones that screen verified, with the same `producedAt` and the
 * same signature.
 *
 * Like `/api/metrics`, it has no authentication of its own and the control plane binds to
 * `127.0.0.1` (CLAUDE.md §5.1). What it serves is meant to be handed out — every section is
 * already under the operator's signature — but who may ask for it belongs with the operator
 * contour of step 20b.
 */

export const dynamic = "force-dynamic";

const JSON_TYPE = "application/json; charset=utf-8";

function readEvidence(): Response {
  const result = exportLivePassport();
  if (!result.ok) {
    // Nothing is built, so there is nothing to serve. A fixed status and an empty body: not the
    // variable at fault, not the policy, not the keys, and not an invitation to make one.
    return new Response(null, { status: 503 });
  }
  return new Response(result.body, {
    status: 200,
    headers: {
      "content-type": JSON_TYPE,
      "content-disposition": 'attachment; filename="evidence-passport.json"',
      "cache-control": "no-store",
    },
  });
}

/** Nothing else is served here; the passport is read, never posted. */
function notAllowed(): Response {
  return new Response(null, { status: 405, headers: { allow: "GET" } });
}

export const POST = notAllowed;
export const PUT = notAllowed;
export const PATCH = notAllowed;
export const DELETE = notAllowed;

export async function GET(): Promise<Response> {
  return workspaceResponse(readEvidence);
}
