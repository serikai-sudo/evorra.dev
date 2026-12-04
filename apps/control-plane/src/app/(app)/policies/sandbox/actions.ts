"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";

import { readModelConfig } from "@/env";
import type { UnavailableReason } from "@/lib/backend";
import { parseRequirement } from "@/lib/compile";
import {
  analyzeOnce,
  runStage,
  type AnalysisDecline,
  type StageName,
  type StageOutcome,
} from "@/lib/sandbox";
import { readSession } from "@/lib/session";

/**
 * The two things a visitor may ask the sandbox to do: compile a rule, and run one stage over the
 * policy on the screen.
 *
 * Both are gated on **being signed in and nothing more** — any role, in either sign-in mode. That
 * is the whole point of the screen, and it is safe for one reason: neither action writes anything.
 * No register, no deployment, no database; the policy lives in this process and is forgotten when
 * it restarts. The gate on proposing a policy version is a different gate in a different file and
 * is not weakened here (`policyAuthor` in `@/lib/propose`).
 *
 * Signed in is still a gate: a compile is a model call and a stage is seconds of CPU, so neither is
 * offered to an anonymous caller. A caller with no session learns nothing from the refusal.
 */

const SANDBOX_PATH = "/policies/sandbox";

const STAGES: readonly StageName[] = ["attacks", "proof", "coverage", "passport"];

const IR_ID = /^ir-[0-9a-f]{32}$/u;

export type AnalyzeState =
  | { readonly status: "idle" }
  | { readonly status: "forbidden" }
  /** The form carried no usable rule. */
  | { readonly status: "invalid" }
  /** Another analysis is already running in this process. */
  | { readonly status: "busy" }
  /** This deployment cannot compile a rule at all. */
  | { readonly status: "unavailable"; readonly reason: UnavailableReason }
  /** The compiler answered, and the answer is not a policy. */
  | { readonly status: "declined"; readonly decline: AnalysisDecline };

export type StageState =
  | { readonly status: "idle" }
  | { readonly status: "forbidden" }
  | { readonly status: "invalid" }
  | { readonly status: "outcome"; readonly outcome: StageOutcome };

/** A session of any role. A reader that throws (no request context) counts as no session. */
async function signedIn(): Promise<boolean> {
  try {
    return (await readSession()).kind === "signed_in";
  } catch {
    return false;
  }
}

/**
 * "Analyze": compiles the rule with the model this deployment has, and shows the policy.
 *
 * On success it redirects to the policy's own address, so the result survives a refresh and can be
 * linked to for as long as this process holds it. Nothing is recorded anywhere.
 */
export async function analyzePolicy(
  _previous: AnalyzeState,
  formData: FormData,
): Promise<AnalyzeState> {
  if (!(await signedIn())) {
    return { status: "forbidden" };
  }
  const requirement = parseRequirement(formData);
  if (requirement === undefined) {
    return { status: "invalid" };
  }
  const result = await analyzeOnce(requirement, { modelConfig: readModelConfig(process.env) });
  switch (result.source) {
    case "busy":
      return { status: "busy" };
    case "unavailable":
      return { status: "unavailable", reason: result.reason };
    case "declined":
      return { status: "declined", decline: result };
    case "fixture":
    case "live":
      redirect(`${SANDBOX_PATH}?policy=${result.data.irId}`);
  }
}

/** "Run this stage": the corpus, the prover, the coverage map or the passport. Never writes. */
export async function computeStage(
  _previous: StageState,
  formData: FormData,
): Promise<StageState> {
  if (!(await signedIn())) {
    return { status: "forbidden" };
  }
  const stage = STAGES.find((candidate) => candidate === formData.get("stage"));
  const policy = formData.get("policy");
  if (stage === undefined || typeof policy !== "string" || !IR_ID.test(policy)) {
    return { status: "invalid" };
  }
  const outcome = await runStage(policy, stage);
  revalidatePath(SANDBOX_PATH, "page");
  return { status: "outcome", outcome };
}
