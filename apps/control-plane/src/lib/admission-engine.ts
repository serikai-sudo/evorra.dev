import { createAdmissionOrchestrator, type AdmissionOrchestrator } from "@mcpshield/admission";
import {
  ADMISSION_EXAMPLE_POLICY,
  buildAdmissionSchemaV1,
  createPolicyEngine,
  type AdmissionAuthzRequest,
  type AuthzDecision,
  type PolicyEngine,
} from "@mcpshield/policy-engine";
import { randomBytes } from "node:crypto";

import type { EntityAttrs } from "./admissions-view";
import { processState } from "./process-state";

/**
 * The admission PDP and orchestrator of this process.
 *
 * Cedar loads once per process (`processState`, because an action and the page are different
 * webpack layers and a module-level `let` would load it twice). A load that fails is forgotten, so
 * the next press tries again instead of replaying the same rejection for the life of the process.
 */

/** The admission policy set. One hand-written policy until a compiler for admissions exists. */
export const ADMISSION_POLICY_ID = "admission-example";
export const ADMISSION_POLICIES: Readonly<Record<string, string>> = Object.freeze({
  [ADMISSION_POLICY_ID]: ADMISSION_EXAMPLE_POLICY,
});

/** Thirty days: how long a reading stays usable for a decision. */
export const SIGNAL_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const state = processState("admission-engine", () => ({
  engine: undefined as Promise<PolicyEngine> | undefined,
}));

export function admissionEngine(): Promise<PolicyEngine> {
  state.engine ??= createPolicyEngine().catch((error: unknown) => {
    state.engine = undefined;
    throw error;
  });
  return state.engine;
}

/** `sig_` and 16 random bytes in base64url: exactly the 22 characters the CHECK asks for. */
export function mintSignalId(random: (size: number) => Buffer = randomBytes): string {
  return `sig_${random(16).toString("base64url")}`;
}

export async function admissionOrchestrator(platformId: string): Promise<AdmissionOrchestrator> {
  return createAdmissionOrchestrator({
    clock: () => new Date(),
    idSource: () => mintSignalId(),
    signalTtlMs: SIGNAL_TTL_MS,
    policyEngine: await admissionEngine(),
    platformId,
    policies: ADMISSION_POLICIES,
  });
}

/** The request the orchestrator builds for an application, rebuilt for the PDP tab. */
export function admissionRequest(
  applicationId: string,
  platformId: string,
  now: number,
): AdmissionAuthzRequest {
  return {
    principal: { type: "Application", id: applicationId },
    action: "approveAdmission",
    resource: { type: "Platform", id: platformId },
    context: { snapshotDate: new Date(now).toISOString().slice(0, 10) },
  };
}

/**
 * The PDP's answer for these attributes now. Not a stored decision: the orchestrator records the
 * outcome and not the PDP's answer, so the PDP tab asks again and says that it did.
 */
export function reevaluate(
  engine: PolicyEngine,
  applicationId: string,
  platformId: string,
  attrs: EntityAttrs,
  now: number,
): AuthzDecision {
  return engine.authorize(admissionRequest(applicationId, platformId, now), {
    policies: ADMISSION_POLICIES,
    schema: buildAdmissionSchemaV1(),
    entities: [
      { uid: { type: "Application", id: applicationId }, attrs: { ...attrs } },
      { uid: { type: "Platform", id: platformId }, attrs: { deploymentId: platformId } },
    ],
  });
}
