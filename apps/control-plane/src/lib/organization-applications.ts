import { buildOperatorEvent, createTransactionalAuditAppender } from "@mcpshield/audit";
import {
  memberships,
  operatorAccounts,
  operatorMemberships,
  organizationApplications,
  policyVersions,
  workspaces,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import {
  canonicalDigest,
  cedarLowering,
  contentId,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { and, asc, desc, eq, sql } from "drizzle-orm";
import { z } from "zod";

import { sqlStateOf } from "./sql-errors";

const text = z
  .string()
  .trim()
  .normalize()
  .min(1)
  .max(200)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u);
const registration = z
  .string()
  .trim()
  .toUpperCase()
  .regex(/^[A-Z0-9][A-Z0-9./-]{0,79}$/);
const jurisdiction = z
  .string()
  .trim()
  .toUpperCase()
  .regex(/^[A-Z]{2}$/);
const application = z.object({ legalName: text, jurisdiction, registrationNumber: registration });
const appendEvent = createTransactionalAuditAppender("operator");
const initialPolicy: SecurityPolicyIR = {
  version: "ir-v1",
  subjects: [],
  resources: [],
  dataClasses: [],
  branches: [],
  rules: [],
};

export type ApplicationInput = z.input<typeof application>;
export type ReviewResult = "approved" | "rejected" | "forbidden" | "invalid" | "conflict";

export function configuredReviewer(actor: string, allowlist: string | undefined): boolean {
  return (allowlist ?? "").split(",").some((email) => email.trim().toLowerCase() === actor);
}

async function reviewerAllowed(
  db: DatabaseTransaction,
  actor: string,
  allowlist: string | undefined,
): Promise<boolean> {
  if (!configuredReviewer(actor, allowlist)) return false;
  const rows = await db
    .select({ sub: operatorAccounts.sub })
    .from(operatorAccounts)
    .where(
      and(
        eq(operatorAccounts.sub, actor),
        eq(operatorAccounts.active, true),
        eq(operatorAccounts.mfaRequired, true),
        sql`${operatorAccounts.roles} @> '["admin"]'::jsonb`,
      ),
    )
    .for("share");
  if (rows.length !== 1) return false;
  await db.execute(sql`select set_config('evorra.application_reviewer', 'yes', true)`);
  return true;
}

export async function readOrganizationApplication(db: Database, actor: string) {
  return db.transaction(async (tx) => {
    await tx.execute(sql`select set_config('evorra.application_actor', ${actor}, true)`);
    const [row] = await tx
      .select()
      .from(organizationApplications)
      .where(eq(organizationApplications.applicant, actor))
      .orderBy(desc(organizationApplications.createdAt))
      .limit(1);
    return row;
  });
}

export async function submitOrganizationApplication(
  db: Database,
  actor: string,
  input: ApplicationInput,
) {
  const parsed = application.safeParse(input);
  if (!parsed.success) return "invalid";
  return db.transaction(async (tx) => {
    const [account] = await tx
      .select({ active: operatorAccounts.active })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, actor))
      .for("share");
    if (!account?.active) return "forbidden";
    await tx.execute(sql`select set_config('evorra.application_actor', ${actor}, true)`);
    await tx
      .insert(organizationApplications)
      .values({ ...parsed.data, applicant: actor })
      .onConflictDoNothing();
    return "submitted";
  });
}

export async function pendingOrganizationReviews(
  db: Database,
  actor: string,
  allowlist: string | undefined,
) {
  return db.transaction(async (tx) => {
    if (!(await reviewerAllowed(tx, actor, allowlist))) return undefined;
    return tx
      .select({
        id: organizationApplications.id,
        applicant: organizationApplications.applicant,
        legalName: organizationApplications.legalName,
        jurisdiction: organizationApplications.jurisdiction,
        registrationNumber: organizationApplications.registrationNumber,
      })
      .from(organizationApplications)
      .where(eq(organizationApplications.status, "pending"))
      .orderBy(asc(organizationApplications.createdAt))
      .limit(100);
  });
}

export async function reviewOrganizationApplication(
  db: Database,
  actor: string,
  allowlist: string | undefined,
  id: string,
  decision: string,
  confirmation: string,
): Promise<ReviewResult> {
  if (!z.uuid().safeParse(id).success || (decision !== "approve" && decision !== "reject"))
    return "invalid";
  try {
    return await db.transaction(async (tx): Promise<ReviewResult> => {
      if (!(await reviewerAllowed(tx, actor, allowlist))) return "forbidden";
      const [row] = await tx
        .select()
        .from(organizationApplications)
        .where(eq(organizationApplications.id, id))
        .for("update");
      if (!row || row.applicant === actor) return "forbidden";
      if (decision === "approve" && confirmation.trim().toLowerCase() !== row.confirmation)
        return "invalid";
      if (row.status === "approved" || row.status === "rejected") return row.status;
      const reviewed = { reviewer: actor, reviewedAt: new Date() };
      if (decision === "reject") {
        await tx
          .update(organizationApplications)
          .set({ ...reviewed, status: "rejected" })
          .where(eq(organizationApplications.id, id));
        return "rejected";
      }
      const [applicant] = await tx
        .select({ active: operatorAccounts.active })
        .from(operatorAccounts)
        .where(eq(operatorAccounts.sub, row.applicant))
        .for("share");
      if (!applicant?.active) return "forbidden";
      const workspaceId = `org-${id}`;
      await tx.execute(sql`select set_config('evorra.workspace_id', ${workspaceId}, true)`);
      await tx.insert(workspaces).values({ id: workspaceId, name: row.legalName });
      await tx.execute(sql`set local role evorra_workspace`);
      await tx.insert(memberships).values({ workspaceId, userSub: row.applicant, role: "owner" });
      await tx
        .insert(operatorMemberships)
        .values({ workspaceId, sub: row.applicant, roles: ["admin"] });
      const lowered = cedarLowering.lower(initialPolicy);
      if (!lowered.ok) throw new Error("initial_policy_invalid");
      const irHash = contentId("ir", initialPolicy).slice(3);
      await tx.insert(policyVersions).values({
        versionNumber: 1n,
        requirementText: "Deny all access until a policy is approved.",
        authorSub: row.applicant,
        irHash,
        policyIr: initialPolicy,
        bundleDigest: canonicalDigest(lowered.output),
      });
      await appendEvent(
        tx,
        buildOperatorEvent({
          kind: "operator_activated",
          operatorSub: actor,
          outcome: "success",
          subjectSub: row.applicant,
          roles: ["admin"],
        }),
      );
      await tx.execute(sql`set local role evorra_identity`);
      await tx
        .update(organizationApplications)
        .set({ ...reviewed, status: "approved", workspaceId })
        .where(eq(organizationApplications.id, id));
      return "approved";
    });
  } catch (error) {
    if (sqlStateOf(error) === "23505") return "conflict";
    throw error;
  }
}
