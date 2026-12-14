"use server";

import { revalidatePath } from "next/cache";

import { readAdmissionPlatformId, readDatabaseConfig } from "@/env";
import { admissionOrchestrator } from "@/lib/admission-engine";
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
  const applicationId = formData.get("applicationId");
  let result;
  try {
    const orchestrator = await admissionOrchestrator(platform.value);
    result = await orchestrator.orchestrate(admissionDatabase(database.value), {
      applicationId: typeof applicationId === "string" ? applicationId : "",
    });
  } catch {
    // Cedar did not load. The orchestrator itself never throws.
    return refusedRun("unavailable");
  }
  revalidatePath("/admissions");
  switch (result.kind) {
    case "decided":
      return Object.freeze({ status: "decided", outcome: result.outcome });
    case "deferred":
      return Object.freeze({ status: "deferred", reason: result.reason });
    case "refused":
      return refusedRun(result.code);
  }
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
