"use server";

import { redirect } from "next/navigation";

import {
  DEMO_SERVER_PATH,
  deployDecision,
  getPolicyChecker,
  type CheckState,
  type DeployState,
} from "@/lib/compile";

/** "Check and build": compile the rule and attack the result. Never throws. */
export async function compileRequirement(
  _previous: CheckState,
  formData: FormData,
): Promise<CheckState> {
  return getPolicyChecker().check(formData);
}

/** "Deploy this policy": re-checks the submitted text; only a passing gate goes on. */
export async function deployPolicy(
  _previous: DeployState,
  formData: FormData,
): Promise<DeployState> {
  const decision = deployDecision(await getPolicyChecker().check(formData));
  if (decision === "deploy") {
    redirect(DEMO_SERVER_PATH);
  }
  return decision;
}
