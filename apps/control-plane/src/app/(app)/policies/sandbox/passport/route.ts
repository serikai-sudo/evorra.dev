import { inWorkspace } from "@/lib/workspace-context";
import { passportBody } from "@/lib/sandbox";
import { readSession } from "@/lib/session";

/** The document is assembled by the sandbox stage; this route only hands over what it made. */
export const dynamic = "force-dynamic";

const IR_ID = /^ir-[0-9a-f]{32}$/u;

/**
 * Downloads the sandbox passport of one policy, as the file a regulator would be handed.
 *
 * Signed in, any role — the same door as the screen that built it. It assembles nothing: a caller
 * who asks for a policy this process never sealed gets a 404, not a run. The body is the exact
 * document the panel verified, signed with this process's own key and attesting nothing.
 */
export async function GET(request: Request): Promise<Response> {
  const state = await readSession();
  if (state.kind !== "signed_in") {
    return new Response(undefined, { status: 403 });
  }
  const requested = new URL(request.url).searchParams.get("policy");
  if (requested === null || !IR_ID.test(requested)) {
    return new Response(undefined, { status: 400 });
  }
  const body = inWorkspace(state.session.workspaceId, () => passportBody(requested));
  if (body === undefined) {
    return new Response(undefined, { status: 404 });
  }
  return new Response(body, {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "content-disposition": `attachment; filename="sandbox-passport-${requested}.json"`,
    },
  });
}
