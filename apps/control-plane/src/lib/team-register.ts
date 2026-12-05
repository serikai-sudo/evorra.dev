import { buildOperatorEvent, createTransactionalAuditAppender } from "@mcpshield/audit";
import {
  operatorAccounts,
  operatorMemberships,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, ne, sql } from "drizzle-orm";

import { beginChainWrite, instantOf } from "./chain-write";
import { canonicalSubject } from "./operator-accounts";
import { sqlStateOf } from "./sql-errors";

/**
 * Taking a member's access away, and recording that it happened, or doing neither.
 *
 * `active` was the one mutable column of the operator register, and until this nothing anywhere
 * set it: an operator who left the bank kept their account. This is also the first thing in the
 * product to emit `operator_deactivated`, which migration `0007` added and nobody wrote.
 *
 * Since migration `0009` the guard admits `roles` as well, so `active` is no longer the only
 * mutable column; `./role-change-register` is the writer that needed it, and this one still names
 * `active` alone.
 *
 * The row and the entry go in **one** transaction, for the reason `./invite-link` gives for doing
 * the same with an activation. Other writers in this console append after committing and report
 * `unlogged` when the chain refuses, which is right for a policy approval — an approved version
 * with no entry is a gap an operator can see and report. It is wrong here: a rights change with no
 * record of it is not a visible gap, it is an untraceable operator. So there is deliberately no
 * `unlogged` outcome below.
 *
 * It is not in `./operator-accounts`, which is that table's reads and is imported by the login
 * path: a write that appends to the audit chain would pull `@mcpshield/audit` into the graph of
 * every sign in.
 */

/** One appender for this module: stateless, and it may only write the operator half. */
const appendOperatorEvent = createTransactionalAuditAppender("operator");

const UNAVAILABLE = Object.freeze({ ok: false, code: "unavailable" } as const);

/**
 * One line on stderr with the step and the SQLSTATE. Never the message: a `DrizzleQueryError`
 * carries the SQL and its bound parameters, which here means two addresses.
 */
function diagnose(step: string, error: unknown): void {
  process.stderr.write(
    `${JSON.stringify({ team_unavailable: true, step, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
}

/**
 * A refusal decided after something has already been written, carried out of the transaction by
 * throwing so that the transaction rolls back. Returning it would commit the write and then report
 * that nothing happened — the finding 2A made about its own claim path.
 *
 * `./invite-link` has its own twin of this for its own result type. They stay separate because the
 * type parameter is the whole value of it: a shared generic class narrows to `unknown` under
 * `instanceof`, and reading `.result` off that needs the cast `no-unsafe-return` exists to prevent.
 */
class PostWriteRefusal extends Error {
  public readonly result: DeactivateMemberResult;

  public constructor(result: DeactivateMemberResult) {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
    this.result = result;
  }
}

export type DeactivateMemberResult =
  | { readonly ok: true; readonly sub: string }
  /**
   * Not an admin, or an admin the register no longer knows as an active one. One code, because it
   * is one answer: this press is not something you may do.
   */
  | { readonly ok: false; readonly code: "forbidden" }
  | { readonly ok: false; readonly code: "invalid_sub" }
  /** A rights change must be made by somebody other than its subject; see below. */
  | { readonly ok: false; readonly code: "self" }
  | { readonly ok: false; readonly code: "not_found" }
  | { readonly ok: false; readonly code: "already_inactive" }
  /** No admin would be left. Unreachable in this build; see the note on the count below. */
  | { readonly ok: false; readonly code: "last_admin" }
  | { readonly ok: false; readonly code: "unavailable" };

/** Whether a `roles` column, read as the untrusted jsonb it is, grants administration. */
function holdsAdmin(roles: unknown): boolean {
  return Array.isArray(roles) && roles.includes("admin");
}

/**
 * How many **other** accounts are active admins right now, or `undefined` when the count cannot be
 * read.
 *
 * Shared by the two writers that can leave a deployment without an administrator — this one, which
 * deactivates a member, and `./role-change-register`, which can revoke `admin` — because a
 * deployment with nobody who can administer it has no way back: there is no `operator_reactivated`
 * event kind, so no screen could undo either act, and §5.3 rules out doing it by hand.
 *
 * It takes the transaction rather than the database on purpose. The question is only worth asking
 * under the caller's lock, between the read that found the target and the write that changes it;
 * asked on its own connection it would answer about a moment that has already passed. Counted in
 * SQL against the column itself, not against a list a screen shaped, so a row whose roles this
 * build cannot read still counts as the admin the database says it is.
 */
export async function otherActiveAdmins(
  tx: DatabaseTransaction,
  excluding: string,
): Promise<number | undefined> {
  const counted = await tx
    .select({ others: sql<number>`count(*)::int`.mapWith(Number) })
    .from(operatorMemberships)
    .where(
      and(
        eq(operatorMemberships.active, true),
        ne(operatorMemberships.sub, excluding),
        sql`exists (select 1 from ${operatorAccounts}
          where ${operatorAccounts.sub} = ${operatorMemberships.sub} and ${operatorAccounts.active})`,
        sql`${operatorMemberships.roles} @> '["admin"]'::jsonb`,
      ),
    );
  const others = counted[0]?.others;
  return others !== undefined && Number.isSafeInteger(others) ? others : undefined;
}

/**
 * Three refusals are decided before the register is touched, because none of them needs it — and
 * because holding the lock that serialises every audit write in the deployment while refusing
 * input would be the wrong thing to do with it:
 *
 * - a caller whose session is not an admin's;
 * - an address that is not one this register can hold;
 * - **the actor's own address.** An admin switching themselves off would lock themselves out of
 *   the only screen that could switch them back on — and no screen can, because there is no
 *   `operator_reactivated` event type, so reactivation would be a rights change with no record of
 *   it. Both sides go through `canonicalSubject` first: comparing raw strings would let
 *   `A@bank.kz` deactivate `a@bank.kz`, which is one person.
 *
 * The rest happens in one SERIALIZABLE transaction whose first statement takes the chain lock, so
 * the snapshot it then reads is current.
 */
export async function deactivateMember(
  deps: { readonly db: Database; readonly clock: () => number },
  input: {
    readonly actorSub: string;
    readonly actorRoles: readonly string[];
    readonly sub: unknown;
  },
): Promise<DeactivateMemberResult> {
  if (!input.actorRoles.includes("admin")) {
    return { ok: false, code: "forbidden" };
  }
  const sub = canonicalSubject(input.sub);
  if (sub === undefined) {
    return { ok: false, code: "invalid_sub" };
  }
  const actor = canonicalSubject(input.actorSub);
  if (actor === undefined) {
    return { ok: false, code: "forbidden" };
  }
  if (actor === sub) {
    return { ok: false, code: "self" };
  }
  const now = instantOf(deps.clock);
  if (now === undefined) {
    return UNAVAILABLE;
  }

  try {
    return await deps.db.transaction(
      async (tx): Promise<DeactivateMemberResult> => {
        await beginChainWrite(tx);

        // The actor as the register knows them, now. A session is an operator token that carries
        // its roles for fifteen minutes and never looks at `operator_accounts`, so somebody
        // deactivated a minute ago still holds one that says `admin`.
        const actors = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, actor))
          .limit(1);
        const live = actors[0];
        if (live?.active !== true || !holdsAdmin(live.roles)) {
          return { ok: false, code: "forbidden" };
        }

        // Locked before anything is counted or written, so two presses cannot each read the
        // other's row as it was and then both change it.
        const targets = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, sub))
          .limit(1)
          .for("update");
        const target = targets[0];
        if (target === undefined) {
          return { ok: false, code: "not_found" };
        }
        if (!target.active) {
          return { ok: false, code: "already_inactive" };
        }

        if (holdsAdmin(target.roles)) {
          // Would any admin be left? Asked of the register rather than of the list the screen
          // drew, and asked under the lock, so the answer cannot change between the question and
          // the write.
          //
          // **Unreachable on this path, and here on purpose.** The actor is an active admin by the
          // read above and is not the target by the check before the transaction, so at least one
          // admin always remains a deactivation. It is reachable from `./role-change-register`,
          // which can take `admin` away — in exactly one case, because that writer lets an admin
          // propose giving up their **own** `admin`, and the actor is then the subject rather than
          // a second admin who would have kept the count above zero. That is why the count is a
          // function both writers call rather than a passage one of them owns.
          const others = await otherActiveAdmins(tx, sub);
          if (others === undefined) {
            // A count that cannot be read is not a licence to remove the last admin.
            return UNAVAILABLE;
          }
          if (others < 1) {
            return { ok: false, code: "last_admin" };
          }
        }

        // `active` alone, and narrow on purpose. The guard — `0003`, replaced by `0006` and
        // again by `0009` — compares with `IS DISTINCT FROM`, so it raises on naming any column
        // outside its allowance with a *different* value, while a column set to what the row
        // already holds is silently fine. Since `0009` that allowance is `active` and `roles`, so
        // the register would no longer stop this statement from carrying a role change: naming one
        // column is this writer's own statement that it changes one thing.
        const switched = await tx
          .update(operatorMemberships)
          .set({ active: false })
          .where(and(eq(operatorMemberships.sub, sub), eq(operatorMemberships.active, true)))
          .returning({ sub: operatorMemberships.sub });
        if (switched.length !== 1) {
          throw new PostWriteRefusal({ ok: false, code: "already_inactive" });
        }

        // The same appender, the same chain and the same lock as an agent's tool call, so one
        // verification covers both in the order they happened. No roles:
        // `operator_deactivated` does not carry them, and `buildOperatorEvent` throws if one is
        // passed.
        await appendOperatorEvent(
          tx,
          buildOperatorEvent({
            kind: "operator_deactivated",
            operatorSub: actor,
            outcome: "success",
            subjectSub: sub,
            now: () => now,
          }),
        );

        return { ok: true, sub };
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    if (error instanceof PostWriteRefusal) {
      // Our own decision, not a failure: rolled back on purpose, and nothing to diagnose.
      return error.result;
    }
    // Every precondition above is decided by a read under the lock, so no SQLSTATE here is
    // something the admin can act on: a duplicate key means the chain head lost a race, a CHECK or
    // the register's own guard raising means a defect in this deployment. All of it is "the
    // register did not do it", and the line on stderr is for whoever runs the deployment.
    diagnose("deactivate", error);
    return UNAVAILABLE;
  }
}
