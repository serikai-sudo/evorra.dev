"use server";

import { revalidatePath } from "next/cache";

import { readAdmissionPlatformId, readDatabaseConfig } from "@/env";
import { admissionOrchestrator } from "@/lib/admission-engine";
import { autoProvisionWorkspace } from "@/lib/admission-provisioning";
import {
  admissionAdmin,
  admissionReviewer,
  recordManualDecision,
  reviewerAllowlist,
} from "@/lib/admissions";
import type { ManualRefusal, ManualState, RunRefusal, RunState } from "@/lib/admissions-view";
import { admissionDatabase } from "@/lib/backend";
import { readSession } from "@/lib/session";

/**
 * The three Server Actions of the admissions screen: run the pipeline again, approve by hand,
 * decline by hand.
 *
 * The pipeline run ends in a tenant when the policy approves: the workspace is provisioned right
 * after the decision, on the same handle, through the pipeline's own door — the entry is signed by
 * the platform principal, not by whoever pressed. A provisioning that does not land is said, not
 * swallowed: the decision stands and the result names the workspace as missing.
 *
 * Each is a POST endpoint with no middleware in front of it, so each asks the gate itself — the
 * page hiding a button is not a check — and the actor comes from the same verified read that
 * allowed the press, never from the form. Then the configuration, then the writer, which opens its
 * own transaction on the `evorra_admission` handle.
 */

function refusedRun(code: RunRefusal): RunState {
  return Object.freeze({ status: "refused", code });
}

function refusedManual(code: ManualRefusal): ManualState {
  return Object.freeze({ status: "refused", code });
}

/** Operator or above and on the reviewer list. Re-runs the orchestrator on one application. */
export async function runOrchestrateAction(
  _previous: RunState,
  formData: FormData,
): Promise<RunState> {
  const reviewer = await admissionReviewer(readSession, reviewerAllowlist());
  if (reviewer === undefined) {
    return refusedRun("forbidden");
  }
  const database = readDatabaseConfig(process.env);
  const platform = readAdmissionPlatformId(process.env);
  if (database.kind !== "present" || platform.kind !== "present") {
    return refusedRun("unavailable");
  }
  const submitted = formData.get("applicationId");
  const applicationId = typeof submitted === "string" ? submitted : "";
  const db = admissionDatabase(database.value);
  let result;
  try {
    const orchestrator = await admissionOrchestrator(platform.value);
    result = await orchestrator.orchestrate(db, { applicationId });
  } catch {
    // Cedar did not load. The orchestrator itself never throws.
    return refusedRun("unavailable");
  }

  let state: RunState;
  switch (result.kind) {
    case "decided":
      state =
        result.outcome === "auto_approve"
          ? await provisionApproved(db, applicationId)
          : Object.freeze({ status: "decided", outcome: result.outcome });
      break;
    case "deferred":
      state = Object.freeze({ status: "deferred", reason: result.reason });
      break;
    case "refused":
      state =
        result.code === "application_not_collecting"
          ? await finishStraggler(db, applicationId)
          : refusedRun(result.code);
      break;
  }
  revalidatePath("/admissions");
  return state;
}

/** The policy has just approved: create the workspace, or say that it is missing. */
async function provisionApproved(
  db: ReturnType<typeof admissionDatabase>,
  applicationId: string,
): Promise<RunState> {
  const provisioned = await autoProvisionWorkspace({ db, clock: Date.now }, { applicationId });
  return provisioned.ok
    ? Object.freeze({ status: "provisioned", workspaceId: provisioned.workspaceId })
    : Object.freeze({ status: "unprovisioned", code: provisioned.code });
}

/**
 * The orchestrator refuses an application that is no longer collecting, and does not say how it
 * was decided. If the policy approved it and the workspace never came — a crash between the two
 * transactions, or a slug that was taken — the pipeline's door finishes it now: it reads the
 * decision itself, under the row lock, and provisions only `auto_approve`. Anything it declines to
 * do leaves the orchestrator's own answer standing.
 */
async function finishStraggler(
  db: ReturnType<typeof admissionDatabase>,
  applicationId: string,
): Promise<RunState> {
  const provisioned = await autoProvisionWorkspace({ db, clock: Date.now }, { applicationId });
  if (provisioned.ok) {
    return provisioned.already
      ? refusedRun("application_not_collecting")
      : Object.freeze({ status: "provisioned", workspaceId: provisioned.workspaceId });
  }
  return provisioned.code === "slug_taken" || provisioned.code === "unavailable"
    ? Object.freeze({ status: "unprovisioned", code: provisioned.code })
    : refusedRun("application_not_collecting");
}

async function decide(
  outcome: "manual_approve" | "manual_decline",
  formData: FormData,
): Promise<ManualState> {
  const allowlist = reviewerAllowlist();
  const admin = await admissionAdmin(readSession, allowlist);
  if (admin === undefined) {
    return refusedManual("forbidden");
  }
  const database = readDatabaseConfig(process.env);
  if (database.kind !== "present") {
    return refusedManual("unavailable");
  }
  const result = await recordManualDecision(
    { db: admissionDatabase(database.value), clock: Date.now, allowlist },
    {
      applicationId: formData.get("applicationId"),
      outcome,
      actorSub: admin.sub,
      actorRoles: admin.roles,
      note: formData.get("note"),
    },
  );
  if (!result.ok) {
    return refusedManual(result.code);
  }
  revalidatePath("/admissions");
  return Object.freeze({ status: "done", outcome });
}

/** Admin on the reviewer list. Decides a `collecting` application as approved. */
export async function manualApproveAction(
  _previous: ManualState,
  formData: FormData,
): Promise<ManualState> {
  return decide("manual_approve", formData);
}

/** Admin on the reviewer list. Decides a `collecting` application as declined. */
export async function manualDeclineAction(
  _previous: ManualState,
  formData: FormData,
): Promise<ManualState> {
  return decide("manual_decline", formData);
}
