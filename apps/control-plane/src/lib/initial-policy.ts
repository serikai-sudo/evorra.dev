import { policyVersions, type DatabaseTransaction } from "@mcpshield/db";
import {
  canonicalDigest,
  cedarLowering,
  contentId,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";

/**
 * Version 1 of a new workspace's policy: deny everything until a policy is approved.
 *
 * Every path that seats a workspace's first administrator writes it, in the same transaction as
 * the seat: a workspace whose register is empty has nothing the console can show as the policy in
 * force, and an empty IR is the deny-by-default reading of "nothing approved yet". One definition,
 * so the reviewed organization flow and the founder seat cannot disagree about what the first
 * version says.
 *
 * The transaction must already be running as `evorra_workspace` with `evorra.workspace_id` set:
 * the row takes its workspace from that setting, and its author must be a member of it.
 */

export const INITIAL_POLICY: SecurityPolicyIR = Object.freeze({
  version: "ir-v1",
  subjects: [],
  resources: [],
  dataClasses: [],
  branches: [],
  rules: [],
});

export const INITIAL_REQUIREMENT = "Deny all access until a policy is approved.";

export async function writeInitialPolicy(
  tx: DatabaseTransaction,
  authorSub: string,
): Promise<void> {
  const lowered = cedarLowering.lower(INITIAL_POLICY);
  if (!lowered.ok) throw new Error("initial_policy_invalid");
  await tx.insert(policyVersions).values({
    versionNumber: 1n,
    requirementText: INITIAL_REQUIREMENT,
    authorSub,
    irHash: contentId("ir", INITIAL_POLICY).slice(3),
    policyIr: INITIAL_POLICY,
    bundleDigest: canonicalDigest(lowered.output),
  });
}
