import type { AdmissionOrchestrator } from "@mcpshield/admission";
import type { Database } from "@mcpshield/db";

import { admissionOrchestrator } from "./admission-engine";
import { type AutoProvisionResult, autoProvisionWorkspace } from "./admission-provisioning";
import type { RunRefusal, RunState } from "./admissions-view";

/**
 * One pass of the admissions pipeline over one application: the three collectors and the policy
 * decide it, and an approval by the policy ends in a workspace.
 *
 * Two callers, one body. The admissions screen runs it when a reviewer presses "Re-run
 * orchestrate"; the public `/apply` action runs it right after an application is written, so a
 * company the policy approves gets its workspace without anybody pressing anything. Neither caller
 * passes anything but the application id; the gate in front of the screen and the rate limits in
 * front of `/apply` belong to the callers.
 *
 * What it can do is exactly what the button could do before it was shared: the orchestrator writes
 * signals and the decision, and only `auto_approve` reaches the pipeline's provisioning door, which
 * signs as the platform principal and reads the decision itself under the row lock. Every other
 * outcome leaves the application where the orchestrator put it, for a reviewer.
 *
 * Never throws: a policy engine that did not load is `unavailable`, and the orchestrator and the
 * provisioning writer answer instead of throwing.
 */

type Provision = (
  deps: { readonly db: Database; readonly clock: () => number },
  input: { readonly applicationId: string },
) => Promise<AutoProvisionResult>;

export type PipelineDeps = {
  /** The `evorra_admission` handle, shared by the orchestrator and the provisioning writer. */
  readonly db: Database;
  readonly platformId: string;
  /** Injected in tests; the real one loads Cedar once per process. */
  readonly loadOrchestrator?: (platformId: string) => Promise<AdmissionOrchestrator>;
  readonly provision?: Provision;
  readonly clock?: () => number;
};

function refused(code: RunRefusal): RunState {
  return Object.freeze({ status: "refused", code });
}

export async function runAdmissionPipeline(
  deps: PipelineDeps,
  applicationId: string,
): Promise<RunState> {
  const load = deps.loadOrchestrator ?? admissionOrchestrator;
  const provision = deps.provision ?? autoProvisionWorkspace;
  const clock = deps.clock ?? Date.now;
  const { db } = deps;

  let result;
  try {
    const orchestrator = await load(deps.platformId);
    result = await orchestrator.orchestrate(db, { applicationId });
  } catch {
    // Cedar did not load. The orchestrator itself never throws.
    return refused("unavailable");
  }

  switch (result.kind) {
    case "decided":
      return result.outcome === "auto_approve"
        ? provisionApproved()
        : Object.freeze({ status: "decided", outcome: result.outcome });
    case "deferred":
      return Object.freeze({ status: "deferred", reason: result.reason });
    case "refused":
      return result.code === "application_not_collecting"
        ? finishStraggler()
        : refused(result.code);
  }

  /** The policy has just approved: create the workspace, or say that it is missing. */
  async function provisionApproved(): Promise<RunState> {
    const provisioned = await provision({ db, clock }, { applicationId });
    return provisioned.ok
      ? Object.freeze({ status: "provisioned", workspaceId: provisioned.workspaceId })
      : Object.freeze({ status: "unprovisioned", code: provisioned.code });
  }

  /**
   * The orchestrator refuses an application that is no longer collecting, and does not say how it
   * was decided. If the policy approved it and the workspace never came (a crash between the two
   * transactions, or a slug that was taken), the pipeline's door finishes it now: it reads the
   * decision itself, under the row lock, and provisions only `auto_approve`. Anything it declines
   * to do leaves the orchestrator's own answer standing.
   */
  async function finishStraggler(): Promise<RunState> {
    const provisioned = await provision({ db, clock }, { applicationId });
    if (provisioned.ok) {
      return provisioned.already
        ? refused("application_not_collecting")
        : Object.freeze({ status: "provisioned", workspaceId: provisioned.workspaceId });
    }
    return provisioned.code === "slug_taken" || provisioned.code === "unavailable"
      ? Object.freeze({ status: "unprovisioned", code: provisioned.code })
      : refused("application_not_collecting");
  }
}
