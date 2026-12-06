"use server";

import { inWorkspace } from "@/lib/workspace-context";
import { revalidatePath } from "next/cache";

import { buildLivePassport } from "@/lib/live-passport";
import { policyAuthor } from "@/lib/propose";
import { readSession } from "@/lib/session";

/** What the operator is told after pressing build. One line each, and no detail from the keys. */
export type BuildState =
  | { readonly status: "idle" }
  /** This session may read the report but not spend the deployment's CPU producing one. */
  | { readonly status: "forbidden" }
  | { readonly status: "built" }
  /** The build refused. The code names the step, never the variable or the value at fault. */
  | { readonly status: "refused"; readonly code: string };

/**
 * "Build the report": produces and signs a fresh Evidence Passport.
 *
 * Gated on the role, and the gate is the same `policyAuthor` both actions of the composer use. An
 * action is a POST endpoint and this build of Next has no middleware in front of one, so the
 * layout's redirect protects the render of the screen and not a request sent straight here with its
 * id. Without the gate, an unauthorised caller could run the twenty-attack corpus in a loop.
 *
 * `force` is deliberate: pressing the button asks for a document of this moment, which is the one
 * case where re-running the corpus is what the operator wants. Every other reader gets the cached
 * one.
 */
export async function buildPassport(): Promise<BuildState> {
  const author = await policyAuthor(readSession);
  if (!author) {
    return { status: "forbidden" };
  }
  const built = await inWorkspace(author.workspaceId, () => buildLivePassport({}, { force: true }));
  // Without this the screen keeps the tree it rendered before the press: the action state changes
  // and nothing else does, so an operator who just built a report would still read "no report has
  // been built" until they reloaded by hand. The document lives in a module variable, which no
  // cache tag covers, so the path is revalidated outright.
  revalidatePath("/evidence/[id]", "page");
  return built.ok ? { status: "built" } : { status: "refused", code: built.code };
}
