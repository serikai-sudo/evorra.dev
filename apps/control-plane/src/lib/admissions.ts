import { operatorAccounts, tenantApplications, type Database } from "@mcpshield/db";
import { isSafeText } from "@mcpshield/security-ir";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { and, eq, sql } from "drizzle-orm";
import { z } from "zod";

import type { ManualRefusal } from "./admissions-view";
import { configuredReviewer } from "./organization-applications";
import { hasRole, type OperatorSession, type SessionState } from "./session";
import { sqlStateOf } from "./sql-errors";

/**
 * Who may see the admissions screen, and the one write it makes: an application decided by hand.
 *
 * **Why a list and not a role.** `tenant_applications` belongs to the platform, not to a tenant:
 * an application is a company that is not yet anybody's workspace. Every tenant's own admin holds
 * `admin` in their workspace, so a role check alone would let the admin of one bank read — and
 * decide — the applications of every other company. The deployment names the people who decide
 * admissions in `EVORRA_ORGANIZATION_REVIEWERS`, the list the organization-application review
 * already uses, and this screen asks for a place on it on top of the role. An empty list is a
 * screen nobody may open: fail closed.
 */

/** `EVORRA_ORGANIZATION_REVIEWERS`, read where it is used so a test can state it. */
export function reviewerAllowlist(): string | undefined {
  return process.env["EVORRA_ORGANIZATION_REVIEWERS"];
}

/** On the list, by the address the session verified. An empty address is on no list. */
export function onReviewerList(sub: string, allowlist: string | undefined): boolean {
  return sub.length > 0 && configuredReviewer(sub, allowlist);
}

/** May open the screen and re-run the pipeline: operator or above, and on the list. */
export function isAdmissionReviewer(
  session: OperatorSession,
  allowlist: string | undefined,
): boolean {
  return hasRole(session, "operator") && onReviewerList(session.sub, allowlist);
}

/** May decide by hand: an admin, and on the list. */
export function isAdmissionAdmin(session: OperatorSession, allowlist: string | undefined): boolean {
  return hasRole(session, "admin") && onReviewerList(session.sub, allowlist);
}

/**
 * The session of an admissions reviewer, or nobody. A Server Action is a POST endpoint with no
 * middleware in front of it, so each one asks this itself; the page hiding a button is not a check.
 */
export async function admissionReviewer(
  readSession: () => Promise<SessionState>,
  allowlist: string | undefined,
): Promise<OperatorSession | undefined> {
  try {
    const state = await readSession();
    return state.kind === "signed_in" && isAdmissionReviewer(state.session, allowlist)
      ? state.session
      : undefined;
  } catch {
    return undefined;
  }
}

export async function admissionAdmin(
  readSession: () => Promise<SessionState>,
  allowlist: string | undefined,
): Promise<OperatorSession | undefined> {
  try {
    const state = await readSession();
    return state.kind === "signed_in" && isAdmissionAdmin(state.session, allowlist)
      ? state.session
      : undefined;
  } catch {
    return undefined;
  }
}

// --- the write ----------------------------------------------------------------------------------

export type ManualDecisionInput = {
  readonly applicationId: string;
  readonly outcome: "manual_approve" | "manual_decline";
  readonly actorSub: string;
  readonly actorRoles: readonly OperatorRoleName[];
  /** Why. Written to the operator's log line, not to the register (no column holds it yet). */
  readonly note: string;
};

export type ManualDecisionResult =
  | { readonly ok: true; readonly decidedAt: Date }
  | { readonly ok: false; readonly code: ManualRefusal };

export type ManualDecisionDeps = {
  /** The `evorra_admission` handle: the only role that may write the decision columns. */
  readonly db: Database;
  /** Epoch milliseconds. Injected so a test states the decision instant. */
  readonly clock: () => number;
  readonly allowlist: string | undefined;
};

/** Not strict: the input carries the decision too, which `decisionSchema` reads. */
const actorSchema = z.object({
  actorSub: z.string().min(1).max(256),
  actorRoles: z
    .array(z.enum(["admin", "operator", "reviewer"]))
    .min(1)
    .max(3),
});

const NOTE_MAX = 1024;
/** How much of the note reaches the log line: enough to read, not enough to flood it. */
const NOTE_LOG_MAX = 256;

const decisionSchema = z.object({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
  outcome: z.enum(["manual_approve", "manual_decline"]),
  note: z
    .string()
    .max(NOTE_MAX * 2)
    .transform((value) => value.trim())
    .pipe(
      z
        .string()
        .min(1)
        .max(NOTE_MAX)
        .refine((value) => isSafeText(value, true)),
    ),
});

/** The same bound the other control-plane writers give their transactions. */
const TRANSACTION_TIMEOUT_MS = 5000;
/** The range `Date` can hold, so `new Date(now)` is never `Invalid Date`. */
const MAX_DATE_MS = 8_640_000_000_000_000;

function refused(code: ManualRefusal): ManualDecisionResult {
  return Object.freeze({ ok: false, code });
}

/**
 * A refusal decided after the UPDATE ran, thrown so the transaction rolls back rather than
 * committing a write and reporting that nothing happened.
 */
class PostWriteRefusal extends Error {
  public readonly result: ManualDecisionResult;

  public constructor(result: ManualDecisionResult) {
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

function holdsAdmin(roles: unknown): boolean {
  return Array.isArray(roles) && roles.includes("admin");
}

/**
 * Decides one `collecting` application by hand: `manual_approve` or `manual_decline`.
 *
 * Never throws. Four gates, and the last two are under the row lock:
 * 1. the actor is an admin on the reviewer list, as the session says;
 * 2. the input has the shape of a decision, note included;
 * 3. the register still knows the actor as an active, MFA-enrolled admin — a session carries its
 *    roles for fifteen minutes, whatever the register has decided since;
 * 4. the application exists and is still `collecting`.
 *
 * The UPDATE names `state = 'collecting'` again and checks it touched exactly one row: the lock
 * already guarantees it, and if it ever did not, the write rolls back instead of being half-made.
 *
 * Nothing is written to the audit chain: there is no admission event type yet, and inventing one is
 * not this step. The note is written to one stderr line after commit, so the reason for a decision
 * made by hand is at least in the operator's log.
 */
export async function recordManualDecision(
  deps: ManualDecisionDeps,
  input: unknown,
): Promise<ManualDecisionResult> {
  const actor = actorSchema.safeParse(input);
  if (
    !actor.success ||
    !actor.data.actorRoles.includes("admin") ||
    !onReviewerList(actor.data.actorSub, deps.allowlist)
  ) {
    return refused("forbidden");
  }
  const actorSub = actor.data.actorSub;

  const decision = decisionSchema.safeParse(input);
  if (!decision.success) {
    return refused("invalid_input");
  }
  const { applicationId, outcome, note } = decision.data;

  let now: number;
  try {
    now = deps.clock();
  } catch {
    return refused("unavailable");
  }
  if (!Number.isInteger(now) || Math.abs(now) > MAX_DATE_MS) {
    return refused("unavailable");
  }
  const decidedAt = new Date(now);

  let result: ManualDecisionResult;
  try {
    result = await deps.db.transaction(
      async (tx): Promise<ManualDecisionResult> => {
        const timeout = sql.raw(`'${String(TRANSACTION_TIMEOUT_MS)}ms'`);
        await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
        await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);

        // No FOR SHARE: `evorra_admission` holds no UPDATE on this table, and Postgres asks for
        // one to lock a row. The read is still inside the decision's transaction.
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
        if (
          account?.active !== true ||
          !account.mfaRequired ||
          !holdsAdmin(account.roles) ||
          !onReviewerList(actorSub, deps.allowlist)
        ) {
          return refused("forbidden");
        }

        const applications = await tx
          .select({ state: tenantApplications.state })
          .from(tenantApplications)
          .where(eq(tenantApplications.id, applicationId))
          .limit(1)
          .for("update");
        const application = applications[0];
        if (application === undefined) {
          return refused("not_found");
        }
        if (application.state === "decided" || application.state === "provisioned") {
          return refused("already_decided");
        }
        if (application.state !== "collecting") {
          return refused("not_collecting");
        }

        const updated = await tx
          .update(tenantApplications)
          .set({ state: "decided", decisionOutcome: outcome, decidedAt })
          .where(
            and(
              eq(tenantApplications.id, applicationId),
              eq(tenantApplications.state, "collecting"),
            ),
          )
          .returning({ id: tenantApplications.id });
        if (updated.length !== 1) {
          throw new PostWriteRefusal(refused("already_decided"));
        }
        return Object.freeze({ ok: true as const, decidedAt });
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    if (error instanceof PostWriteRefusal) {
      return error.result;
    }
    diagnose(error);
    return refused("unavailable");
  }

  if (result.ok) {
    // After the commit, so the line never claims a decision that rolled back.
    process.stderr.write(
      `${JSON.stringify({
        admission_manual_decision: true,
        application_id: applicationId,
        outcome,
        actor_sub: actorSub,
        note: note.slice(0, NOTE_LOG_MAX),
      })}\n`,
    );
  }
  return result;
}
