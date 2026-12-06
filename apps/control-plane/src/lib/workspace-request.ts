import { redirect } from "next/navigation";

import { readOperatorIdentity, readSession } from "./session";
import { inWorkspace } from "./workspace-context";

export function workspacePage<Args extends unknown[], Result>(
  render: (...args: Args) => Promise<Result>,
) {
  return async (...args: Args): Promise<Result> => {
    const session = await readSession();
    if (session.kind !== "signed_in") {
      redirect((await readOperatorIdentity()) ? "/signin/workspaces" : "/signin");
    }
    return inWorkspace(session.session.workspaceId, () => render(...args));
  };
}

export async function workspaceResponse(
  render: () => Response | Promise<Response>,
): Promise<Response> {
  const session = await readSession();
  if (session.kind !== "signed_in") return new Response(null, { status: 403 });
  return inWorkspace(session.session.workspaceId, render);
}
