"use server";

import { inWorkspace } from "@/lib/workspace-context";
import { revalidatePath } from "next/cache";

import { runLiveAttacks } from "@/lib/live-attacks";
import { policyAuthor } from "@/lib/propose";
import { readSession } from "@/lib/session";

/** What the operator is told after pressing run. One line each, and no detail from the run. */
export type RunState =
  | { readonly status: "idle" }
  /** This session may read the results but not spend the deployment's CPU producing them. */
  | { readonly status: "forbidden" }
  | { readonly status: "ran" }
  /** The run refused. The code names the step, never the variable or the value at fault. */
  | { readonly status: "refused"; readonly code: string };

/**
 * "Run attacks": runs the twenty-attack corpus against the live composition and scores it.
 *
 * Gated on the role with the same `policyAuthor` the composer and the passport build use. An
 * action is a POST endpoint and this build of Next has no middleware in front of one, so the
 * layout's redirect protects the render of the screen and not a request sent straight here with its
 * id. Without the gate, an unauthorised caller could run the corpus in a loop.
 *
 * `force` is deliberate: pressing the button asks for a run of this moment, which is the one case
 * where re-running the corpus is what the operator wants. Every other reader gets the kept one.
 */
export async function runAttacks(): Promise<RunState> {
  const author = await policyAuthor(readSession);
  if (!author) {
    return { status: "forbidden" };
  }
  const result = await inWorkspace(author.workspaceId, () => runLiveAttacks({}, { force: true }));
  // Without this the tab keeps the tree it rendered before the press: the action state changes and
  // nothing else does, so an operator who just ran the attacks would still read "no run yet" until
  // they reloaded by hand. The run lives in a module variable, which no cache tag covers, so the
  // path is revalidated outright.
  revalidatePath("/policies/[versionNumber]/attacks", "page");
  return result.ok ? { status: "ran" } : { status: "refused", code: result.code };
}
