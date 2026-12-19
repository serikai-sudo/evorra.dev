"use server";

import { revalidatePath } from "next/cache";

import { readAdmissionPlatformId, readDatabaseConfig } from "@/env";
import { runAdmissionPipeline } from "@/lib/admission-pipeline";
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
 * The pipeline run is `runAdmissionPipeline` (`lib/admission-pipeline.ts`), the same pass `/apply`
 * makes right after a submission: it ends in a tenant when the policy approves, signed by the
 * platform principal, not by whoever pressed. A provisioning that does not land is said, not
 * swallowed: the decision stands and the result names the workspace as missing. The button stays
 * for what the submission could not finish: a deferred application, or a straggler.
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
  const state = await runAdmissionPipeline(
    { db: admissionDatabase(database.value), platformId: platform.value },
    applicationId,
  );
  revalidatePath("/admissions");
  return state;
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
