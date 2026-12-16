import {
  buildOperatorEvent,
  createTransactionalAuditAppender,
  PLATFORM_ADMISSION_PRINCIPAL,
} from "@mcpshield/audit";
import {
  operatorAccounts,
  tenantApplications,
  workspaces,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq } from "drizzle-orm";
import { z } from "zod";

import { beginChainWrite, instantOf } from "./chain-write";
import { canonicalSubject } from "./operator-accounts";
import { configuredReviewer } from "./organization-applications";
import { sqlStateOf } from "./sql-errors";

/**
 * Provisioning a workspace from an application an admin approved by hand, and recording that it
 * happened, or doing neither.
 *
 * An application decided `manual_approve` (`./admissions`, `recordManualDecision`) is a company
 * somebody said yes to, and nothing more: no workspace exists for it. This is the one write that
 * turns it into a tenant — `decided` becomes `provisioned`, a `workspaces` row appears under the
 * slug the applicant asked for, and `tenant_provisioned` is appended to the audit chain — in one
 * SERIALIZABLE transaction under `evorra_admission`, the role migration 0015 gave exactly these
 * privileges.
 *
 * The entry goes to the **platform** chain, the rows with no workspace: provisioning is done to a
 * tenant, not by one, and recording it in the deciding admin's own workspace would put into that
 * tenant's trail something that tenant did not do. 0015 confines the role to that chain, so the
 * head the appender reads is the platform's and nobody else's.
 *
 * The row, the application and the entry are one transaction, for the reason `./team-register`
 * gives: a tenant that exists with no record of who created it is not a visible gap, it is an
 * untraceable tenant. So there is no `unlogged` outcome, and a refusal decided after a statement
 * has run is thrown, never returned — returning it would commit what was written and report that
 * nothing was.
 *
 * Its own module rather than `./admissions`: that one is imported by the screen and reaches
 * `next/headers` through the session, and its decision writer is pinned to append nothing. This
 * one imports nothing from Next, so the hosted-db suite drives it directly.
 *
 * Two doors to one write. `provisionWorkspace` takes an application a person approved, and its
 * authority is that person: an admin on the reviewer list, as the register knows them now.
 * `autoProvisionWorkspace` takes an application the policy approved on its own, and its authority
 * is that decision, written into the row by the orchestrator: there is no person to ask, so the
 * entry is signed by the platform principal of the admission pipeline. Each door accepts its own
 * outcome and no other — the human door cannot provision what the PDP decided, and the pipeline
 * cannot provision what a person decided — and both run the same core, so the row, the
 * application and the entry cannot drift apart between them.
 */

export type ProvisionRefusal =
  /** Not an admin on the reviewer list, by the session or by the register now. */
  | "forbidden"
  | "invalid_input"
  | "not_found"
  /** Still collecting, never submitted, or archived: nothing was decided yet. */
  | "not_decided"
  /** Decided, but declined or approved by the policy rather than by a person. */
  | "not_manual_approval"
  /** Another workspace already holds the slug the applicant asked for. */
  | "slug_taken"
  | "unavailable";

export type ProvisionResult =
  | { readonly ok: true; readonly workspaceId: string; readonly already: boolean }
  | { readonly ok: false; readonly code: ProvisionRefusal };

export type AutoProvisionRefusal =
  | "invalid_input"
  | "not_found"
  /** Still collecting, never submitted, or archived: nothing was decided yet. */
  | "not_decided"
  /** Decided, but declined, or approved by a person rather than by the policy. */
  | "not_auto_approval"
  /** Another workspace already holds the slug the applicant asked for. */
  | "slug_taken"
  | "unavailable";

export type AutoProvisionResult =
  | { readonly ok: true; readonly workspaceId: string; readonly already: boolean }
  | { readonly ok: false; readonly code: AutoProvisionRefusal };

/** Every code either door can answer. */
type AnyRefusal = ProvisionRefusal | AutoProvisionRefusal;

/** What a refusal decided after a statement ran can be: the same two codes on both doors. */
type PostWriteResult = { readonly ok: false; readonly code: "slug_taken" | "unavailable" };

/**
 * The outcome each door accepts, and the code it answers for any other. Read by the core, so a
 * door names its approval once and the refusal follows from it.
 */
const OUTCOME_MISMATCH = Object.freeze({
  manual_approve: "not_manual_approval",
  auto_approve: "not_auto_approval",
} as const);

type Approval = keyof typeof OUTCOME_MISMATCH;

export type ProvisionDeps = {
  /** The `evorra_admission` handle: the one role 0015 lets create a workspace from an application. */
  readonly db: Database;
  /** Epoch milliseconds. Injected so a test states the instant of the entry. */
  readonly clock: () => number;
  /** `EVORRA_ORGANIZATION_REVIEWERS`, as `./admissions` reads it. */
  readonly allowlist: string | undefined;
};

/**
 * The pipeline's door asks nobody, so it takes no reviewer list: a field it would have to ignore
 * would invite the belief that something gates it. `ProvisionDeps` fits as well.
 */
export type AutoProvisionDeps = {
  /** The `evorra_admission` handle, as for the human door. */
  readonly db: Database;
  /** Epoch milliseconds. Injected so a test states the instant of the entry. */
  readonly clock: () => number;
};

/** Not strict: the input carries the application too, which `provisionSchema` reads. */
const actorSchema = z.object({
  actorSub: z.string().min(1).max(256),
  actorRoles: z
    .array(z.enum(["admin", "operator", "reviewer"]))
    .min(1)
    .max(3),
});

const provisionSchema = z.object({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
});

/** One appender for this module: stateless, and it may only write the operator half. */
const appendOperatorEvent = createTransactionalAuditAppender("operator");

function refused<Code extends AnyRefusal>(code: Code): { readonly ok: false; readonly code: Code } {
  return Object.freeze({ ok: false as const, code });
}

/** A refusal decided after a statement ran, thrown so the whole transaction rolls back. */
class PostWriteRefusal extends Error {
  public readonly result: PostWriteResult;

  public constructor(result: PostWriteResult) {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
    this.result = result;
  }
}

/** SQLSTATE only: the message carries the statement and its parameters, the applicant's data. */
function diagnose(error: unknown): void {
  process.stderr.write(
    `${JSON.stringify({ admission_unavailable: true, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
}

/** The boundary of both doors: a thrown refusal is its result, anything else is `unavailable`. */
function settle(error: unknown): PostWriteResult {
  if (error instanceof PostWriteRefusal) {
    return error.result;
  }
  diagnose(error);
  return refused("unavailable");
}

function holdsAdmin(roles: unknown): boolean {
  return Array.isArray(roles) && roles.includes("admin");
}

/**
 * Provisions the workspace one `decided` / `manual_approve` application asked for.
 *
 * Never throws. Refused before the register is touched: a session that is not an admin's on the
 * reviewer list, and an id that is not an application id. Then, under the chain lock and the row
 * lock: the register still knows the actor as an active, MFA-enrolled admin; the application
 * exists, was decided, and was approved by a person. An application already provisioned answers
 * `already: true` and writes nothing, so a repeated press is not a second tenant or a second entry.
 */
export async function provisionWorkspace(
  deps: ProvisionDeps,
  input: unknown,
): Promise<ProvisionResult> {
  const actor = actorSchema.safeParse(input);
  if (!actor.success || !actor.data.actorRoles.includes("admin")) {
    return refused("forbidden");
  }
  // The canonical spelling, compared with the list and written to the trail: `A@bank.kz` and
  // `a@bank.kz` are one person, and the chain is read by matching these strings.
  const actorSub = canonicalSubject(actor.data.actorSub);
  if (actorSub === undefined || !configuredReviewer(actorSub, deps.allowlist)) {
    return refused("forbidden");
  }

  const request = provisionSchema.safeParse(input);
  if (!request.success) {
    return refused("invalid_input");
  }
  const { applicationId } = request.data;

  const now = instantOf(deps.clock);
  if (now === undefined) {
    return refused("unavailable");
  }

  try {
    return await deps.db.transaction(
      async (tx): Promise<ProvisionResult> => {
        await beginChainWrite(tx);

        // The actor as the register knows them now: a session carries its roles for fifteen
        // minutes, whatever the register has decided since.
        const accounts = await tx
          .select({
            active: operatorAccounts.active,
            mfaRequired: operatorAccounts.mfaRequired,
            roles: operatorAccounts.roles,
          })
          .from(operatorAccounts)
          .where(eq(operatorAccounts.sub, actorSub))
          .limit(1);
        const account = accounts[0];
        if (account?.active !== true || !account.mfaRequired || !holdsAdmin(account.roles)) {
          return refused("forbidden");
        }

        return provisionCore(tx, {
          applicationId,
          requiredOutcome: "manual_approve",
          operatorSub: actorSub,
          now,
        });
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    return settle(error);
  }
}

/**
 * Provisions the workspace one `decided` / `auto_approve` application asked for: the door the
 * admission pipeline uses after the policy approved an application on its own.
 *
 * Never throws. No person is asked, because none decided: the authority is the decision itself,
 * which only the orchestrator writes, and which the core reads again under the row lock. So no
 * role, no reviewer list and no account is read here, and the entry is signed by the platform
 * principal of the admission pipeline rather than by whoever pressed a button. An application a
 * person approved is refused (`not_auto_approval`): that one is theirs to provision. An application
 * already provisioned answers `already: true` and writes nothing, so a re-run that finds a decided
 * application without its workspace finishes it, and one that finds it finished changes nothing.
 */
export async function autoProvisionWorkspace(
  deps: AutoProvisionDeps,
  input: unknown,
): Promise<AutoProvisionResult> {
  const request = provisionSchema.safeParse(input);
  if (!request.success) {
    return refused("invalid_input");
  }
  const { applicationId } = request.data;

  const now = instantOf(deps.clock);
  if (now === undefined) {
    return refused("unavailable");
  }

  try {
    return await deps.db.transaction(
      async (tx): Promise<AutoProvisionResult> => {
        await beginChainWrite(tx);

        return provisionCore(tx, {
          applicationId,
          requiredOutcome: "auto_approve",
          operatorSub: PLATFORM_ADMISSION_PRINCIPAL,
          now,
        });
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    return settle(error);
  }
}

type CoreResult<Mismatch> =
  | { readonly ok: true; readonly workspaceId: string; readonly already: boolean }
  | {
      readonly ok: false;
      readonly code: "not_found" | "not_decided" | Mismatch | "slug_taken" | "unavailable";
    };

/**
 * The write both doors share, from the row lock to the entry, on the caller's transaction and
 * after the caller has taken the chain lock. `requiredOutcome` is named twice — before the write,
 * to refuse, and in the UPDATE's own predicate — so the row that changes is the row that was
 * judged, whatever moved between the two.
 */
async function provisionCore<Outcome extends Approval>(
  tx: DatabaseTransaction,
  args: {
    readonly applicationId: string;
    readonly requiredOutcome: Outcome;
    readonly operatorSub: string;
    readonly now: number;
  },
): Promise<CoreResult<(typeof OUTCOME_MISMATCH)[Outcome]>> {
  const { applicationId, requiredOutcome, operatorSub, now } = args;

  // One read brings everything the write needs, under the lock it holds to the end.
  const applications = await tx
    .select({
      state: tenantApplications.state,
      decisionOutcome: tenantApplications.decisionOutcome,
      requestedWorkspaceSlug: tenantApplications.requestedWorkspaceSlug,
      provisionedWorkspaceId: tenantApplications.provisionedWorkspaceId,
      orgLegalName: tenantApplications.orgLegalName,
    })
    .from(tenantApplications)
    .where(eq(tenantApplications.id, applicationId))
    .limit(1)
    .for("update");
  const application = applications[0];
  if (application === undefined) {
    return refused("not_found");
  }
  if (application.state === "provisioned" && application.provisionedWorkspaceId !== null) {
    return Object.freeze({
      ok: true as const,
      workspaceId: application.provisionedWorkspaceId,
      already: true,
    });
  }
  if (application.state !== "decided") {
    return refused("not_decided");
  }
  if (application.decisionOutcome !== requiredOutcome) {
    return refused(OUTCOME_MISMATCH[requiredOutcome]);
  }
  const workspaceId = application.requestedWorkspaceSlug;

  try {
    await tx.insert(workspaces).values({ id: workspaceId, name: application.orgLegalName });
  } catch (error) {
    if (sqlStateOf(error) === "23505") {
      throw new PostWriteRefusal(refused("slug_taken"));
    }
    throw error;
  }

  const updated = await tx
    .update(tenantApplications)
    .set({ state: "provisioned", provisionedWorkspaceId: workspaceId })
    .where(
      and(
        eq(tenantApplications.id, applicationId),
        eq(tenantApplications.state, "decided"),
        eq(tenantApplications.decisionOutcome, requiredOutcome),
      ),
    )
    .returning({ id: tenantApplications.id });
  if (updated.length !== 1) {
    throw new PostWriteRefusal(refused("unavailable"));
  }

  await appendOperatorEvent(
    tx,
    buildOperatorEvent({
      kind: "tenant_provisioned",
      operatorSub,
      outcome: "success",
      applicationId,
      workspaceId,
      now: () => now,
    }),
  );

  return Object.freeze({ ok: true as const, workspaceId, already: false });
}
