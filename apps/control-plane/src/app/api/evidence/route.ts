import { exportLivePassport } from "@/lib/live-passport";

/**
 * The one file a regulator takes away. It carries the requirement, its IR, the four lowered
 * layers, the cross-layer report, a real 20-attack run, the coverage of the 25 domains and the
 * signed documents that back the attestations it records — and `verifyPassport` checks every one
 * of those against the IR in the file, without trusting this deployment for any of it.
 *
 * Building one runs the security gate against the live composition, so this is a deliberate,
 * on-demand action and one at a time: a second concurrent request is told the first is running
 * rather than being served a second gate run.
 *
 * Like `/api/metrics`, it has no authentication of its own and the control plane binds to
 * `127.0.0.1` (CLAUDE.md §5.1). What it serves is meant to be handed out — every section is
 * already under the operator's signature — but who may ask for it belongs with the operator
 * contour of step 20b.
 */

export const dynamic = "force-dynamic";

const JSON_TYPE = "application/json; charset=utf-8";

export async function GET(): Promise<Response> {
  const result = await exportLivePassport();
  if (!result.ok) {
    // A fixed code and nothing else: not the variable at fault, not the policy, not the keys.
    // 503 for "there is nothing to describe", 409 for "a build is already running".
    return new Response(null, {
      status: result.code === "busy" ? 409 : 503,
      headers: result.code === "busy" ? { "retry-after": "30" } : {},
    });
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
