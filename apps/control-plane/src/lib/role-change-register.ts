import { buildOperatorEvent, createTransactionalAuditAppender } from "@mcpshield/audit";
import {
  operatorMemberships,
  roleChangeProposals,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, sql } from "drizzle-orm";

import { beginChainWrite, CHAIN_WRITE_TIMEOUT_MS, instantOf } from "./chain-write";
import { canonicalSubject } from "./operator-accounts";
import { sqlStateOf } from "./sql-errors";
import { otherActiveAdmins } from "./team-register";

/**
 * Granting and revoking `admin`, which takes two admins (feature 4).
 *
 * Until this module `admin` could not be created from the console at all, and both reasons were
 * deliberate. An invitation's `roles` CHECK admits only reviewer and operator, because a one-time
 * link is claimed by somebody nobody is watching. And the guard on `operator_accounts` raised on
 * any UPDATE that named `roles`, so there was no second path either. Apart from the admin seeded by
 * whoever installed the deployment there were no admins and no way to make one — which left the
 * four-eyes rule on policy versions resting on a second admin that could not come into existence.
 *
 * So one admin proposes, a **different** admin approves, and only the approval moves anybody's
 * roles. `role_change_proposals_four_eyes` refuses an approver equal to the proposer in the
 * database as well, exactly as `policy_versions_four_eyes` does, so no amount of error in an
 * action lets one person both propose and approve.
 *
 * **This is the first and only emitter of `role_changed`**, a kind migration `0007` added and
 * nothing wrote. The subject's row and that entry move in **one** transaction, for the reason
 * `./team-register` gives at length: a policy approval with no entry is a gap an operator can see,
 * but a rights change with no record of it is an untraceable operator. There is therefore
 * deliberately no `unlogged` outcome below.
 *
 * **Scope.** Only changes that give or take `admin`. `reviewer` ⇄ `operator` is not expressible
 * here, and is not refused as an error of the caller's — it is simply a change this step does not
 * make, which `not_admin_change` says in one word.
 *
 * **What the schema can no longer do for us.** Migration `0009` had to let `roles` change at all,
 * so the register alone no longer refuses a bare role UPDATE. The guarantee is that table's CHECK
 * plus this module being the one writer. A trigger consulting the proposals table from
 * `operator_accounts` could close that, at the cost of coupling the two; it is not this step.
 *
 * It is not in `./team-register` because that module is the member list's two acts and this is a
 * register of its own, the way `./policy-register` sits apart from `./governance`; the one thing
 * they must share — "would an admin be left?" — is shared as a function, under each caller's lock.
 */

/** `rc_` and 16 random bytes in base64url, as `role_change_proposals_id_shape` demands. */
const ID_PATTERN = /^rc_[A-Za-z0-9_-]{22}$/;
const ID_BYTES = 16;

/** One appender for this module: stateless, and it may only write the operator half. */
const appendOperatorEvent = createTransactionalAuditAppender("operator");

const UNAVAILABLE = Object.freeze({ ok: false, code: "unavailable" } as const);

/** What a proposal asks for. The form submits this, never a set of roles; see `roleChangeOf`. */
export const ROLE_CHANGE_KINDS = ["grant", "revoke"] as const;

export type RoleChangeKind = (typeof ROLE_CHANGE_KINDS)[number];

/**
 * What the subject keeps when `admin` is revoked. Stated by the proposer, never implied: the
 * column must hold a non-empty subset of the three roles, so revoking `admin` from somebody who
 * holds nothing else has to land somewhere, and a default chosen here would be this module
 * deciding what somebody may still do.
 */
export const REMAINING_ROLES = ["reviewer", "operator"] as const;

export type RemainingRole = (typeof REMAINING_ROLES)[number];

/**
 * One line on stderr with the step and the SQLSTATE. Never the message: a `DrizzleQueryError`
 * carries the SQL and its bound parameters, which here means two addresses.
 */
function diagnose(step: string, error: unknown): void {
  process.stderr.write(
    `${JSON.stringify({ role_change_unavailable: true, step, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
}

/**
 * A refusal decided after something has already been written, carried out of the transaction by
 * throwing so that it rolls back. Returning it would commit the write and then report that nothing
 * happened — the finding 2A made about its own claim path.
 *
 * Its own class rather than a shared generic, for the reason `./team-register` gives: a shared one
 * narrows to `unknown` under `instanceof`, and reading `.result` off that needs the cast
 * `no-unsafe-return` exists to prevent.
 */
class PostWriteRefusal extends Error {
  public readonly result: ApproveRoleChangeResult;

  public constructor(result: ApproveRoleChangeResult) {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
    this.result = result;
  }
}

/** Whether a `roles` column, read as the untrusted jsonb it is, grants administration. */
function holdsAdmin(roles: readonly string[]): boolean {
  return roles.includes("admin");
}

/**
 * A `roles` column as a list this module can reason about: known roles, sorted, without repeats.
 *
 * Sorted and deduplicated because `from_roles` is compared with the subject's roles at approval
 * time and the two must not differ over spelling order; known-only because an unknown role is one
 * the database's own CHECK forbids, so carrying it into a `to_roles` would be this console writing
 * a value it cannot read back.
 */
function knownRoles(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const known = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== "string" || !ROLE_NAMES.includes(entry)) {
      return undefined;
    }
    known.add(entry);
  }
  return known.size === 0 ? undefined : [...known].sort();
}

/** Mirrors the `operator_accounts.roles` CHECK; the order here is the canonical one. */
const ROLE_NAMES: readonly string[] = ["admin", "operator", "reviewer"];

export type RoleChangeDeps = {
  readonly db: Database;
  /** Epoch milliseconds. Injected so a decision is reproducible in a test. */
  readonly clock: () => number;
};

export type ProposeRoleChangeDeps = RoleChangeDeps & {
  readonly random: (bytes: number) => Uint8Array;
};

export type ProposeRoleChangeInput = {
  /** The admin pressing the button, as their verified session names them. */
  readonly actorSub: string;
  /** Their roles, from the same verified session. */
  readonly actorRoles: readonly string[];
  readonly subjectSub: unknown;
  readonly change: unknown;
  /** Which single role the subject keeps when `admin` is revoked. */
  readonly remaining: unknown;
};

export type ProposeRoleChangeResult =
  | {
      readonly ok: true;
      readonly id: string;
      readonly subjectSub: string;
      readonly fromRoles: readonly string[];
      readonly toRoles: readonly string[];
    }
  /**
   * Not an admin — including an admin whose account the register has since deactivated. A session
   * carries its roles for fifteen minutes without consulting the register, so the second case is
   * visible only here, and it is the same answer: they may not propose.
   */
  | { readonly ok: false; readonly code: "forbidden" }
  | { readonly ok: false; readonly code: "invalid_sub" }
  /** Neither a grant nor a revocation, or a revocation that does not say what is kept. */
  | { readonly ok: false; readonly code: "invalid_change" }
  | { readonly ok: false; readonly code: "not_found" }
  /** A deactivated account's roles are not worth moving; switch it back on first — nothing can. */
  | { readonly ok: false; readonly code: "subject_inactive" }
  /** Already an admin, so there is nothing to grant. */
  | { readonly ok: false; readonly code: "already_admin" }
  /** Not an admin, so there is nothing to revoke. */
  | { readonly ok: false; readonly code: "not_admin" }
  /** The roles this would install are the roles they already hold. */
  | { readonly ok: false; readonly code: "unchanged" }
  /** Revoking this would leave the deployment with nobody who can administer it. */
  | { readonly ok: false; readonly code: "last_admin" }
  /** A proposal about this person is already waiting for a second admin. */
  | { readonly ok: false; readonly code: "pending_exists" }
  | { readonly ok: false; readonly code: "unavailable" };

/** A fresh proposal id. `undefined` if the random source did not answer as asked. */
function newProposalId(random: (bytes: number) => Uint8Array): string | undefined {
  const bytes = random(ID_BYTES);
  if (bytes.length !== ID_BYTES) {
    return undefined;
  }
  const id = `rc_${Buffer.from(bytes).toString("base64url")}`;
  return ID_PATTERN.test(id) ? id : undefined;
}

/** What the caller asked for, or nothing. A revocation must name what is kept. */
function roleChangeOf(
  change: unknown,
  remaining: unknown,
): { readonly kind: RoleChangeKind; readonly remaining?: RemainingRole } | undefined {
  if (change === "grant") {
    return { kind: "grant" };
  }
  if (change !== "revoke") {
    return undefined;
  }
  const kept = REMAINING_ROLES.find((role) => role === remaining);
  return kept === undefined ? undefined : { kind: "revoke", remaining: kept };
}

/**
 * Appends a pending proposal and answers its id.
 *
 * Four refusals happen before the register is touched, because none of them needs it and because
 * the alternative is learning things from a register one may not read: below the role gate nothing
 * here discovers whether the deployment has a database, whether an address is an account, or
 * whether a proposal about them is outstanding.
 *
 * `from_roles` and `to_roles` are **computed from the subject's row**, read under its lock, rather
 * than submitted. A form that could name the roles to install could name any pair, and the approver
 * would then be agreeing to whatever the proposer typed; this way a proposal is a transition from
 * what the register actually held.
 *
 * One SERIALIZABLE transaction, with its own timeouts and **without** the chain lock: this writer
 * appends no entry, and that lock serialises every audit write in the deployment, so holding it to
 * insert a proposal would be the wrong thing to do with it.
 *
 * Revoking one's own `admin` is allowed. A second admin still has to approve, so four eyes holds,
 * and an admin standing down is a thing that happens. Granting to oneself cannot arise: the
 * proposer is an admin already, so it lands on `already_admin`.
 *
 * Never throws. Every failure is a code, and no code carries a value from a row.
 */
export async function proposeRoleChange(
  deps: ProposeRoleChangeDeps,
  input: ProposeRoleChangeInput,
): Promise<ProposeRoleChangeResult> {
  // Role first, as everywhere on this path.
  if (!input.actorRoles.includes("admin")) {
    return { ok: false, code: "forbidden" };
  }
  const change = roleChangeOf(input.change, input.remaining);
  if (change === undefined) {
    return { ok: false, code: "invalid_change" };
  }
  const subject = canonicalSubject(input.subjectSub);
  if (subject === undefined) {
    return { ok: false, code: "invalid_sub" };
  }
  const actor = canonicalSubject(input.actorSub);
  if (actor === undefined) {
    return { ok: false, code: "forbidden" };
  }
  const now = instantOf(deps.clock);
  const id = newProposalId(deps.random);
  if (now === undefined || id === undefined) {
    return UNAVAILABLE;
  }
  // From this clock, and whole milliseconds, which `role_change_proposals_created_at_ms` requires.
  // The column has a database default; using it would be measuring one register against two
  // clocks, the mistake `./invite-link` documents for an invitation's lifetime.
  const createdAt = new Date(now);

  try {
    return await deps.db.transaction(
      async (tx): Promise<ProposeRoleChangeResult> => {
        await beginRegisterWrite(tx);

        // The admin as the register knows them, now.
        const actors = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, actor))
          .limit(1);
        const live = actors[0];
        const liveRoles = live === undefined ? undefined : knownRoles(live.roles);
        if (live?.active !== true || liveRoles === undefined || !holdsAdmin(liveRoles)) {
          return { ok: false, code: "forbidden" };
        }

        // Locked before anything is computed or written, so the roles this proposal records are
        // the roles that were there when it was made.
        const subjects = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, subject))
          .limit(1)
          .for("update");
        const target = subjects[0];
        if (target === undefined) {
          return { ok: false, code: "not_found" };
        }
        if (!target.active) {
          return { ok: false, code: "subject_inactive" };
        }
        const fromRoles = knownRoles(target.roles);
        if (fromRoles === undefined) {
          // A row naming a role this build cannot read is not one to compute a transition from:
          // `to_roles` would have to drop it, and dropping a right nobody asked to drop is worse
          // than refusing. The screen counts such rows rather than offering them.
          return UNAVAILABLE;
        }

        const toRoles = targetRoles(fromRoles, change);
        if (typeof toRoles === "string") {
          return { ok: false, code: toRoles };
        }

        if (holdsAdmin(fromRoles) && !holdsAdmin(toRoles)) {
          // Would any admin be left? Asked of the register under this lock, by the same function
          // the deactivation path uses, so the two cannot drift apart.
          //
          // **This is the one place in the console that reaches it**, and only for the admin who
          // proposes giving up their own `admin`: the actor is an active admin by the read above,
          // so any other subject leaves the actor behind and the count is at least one. The lone
          // admin standing down is therefore refused here — a deployment with nobody who can
          // administer it has no way back, because no `operator_reactivated` kind exists.
          const others = await otherActiveAdmins(tx, subject);
          if (others === undefined) {
            // A count that cannot be read is not a licence to remove the last admin.
            return UNAVAILABLE;
          }
          if (others < 1) {
            return { ok: false, code: "last_admin" };
          }
        }

        const pending = await tx
          .select({ id: roleChangeProposals.id })
          .from(roleChangeProposals)
          .where(
            and(
              eq(roleChangeProposals.subjectSub, subject),
              eq(roleChangeProposals.state, "pending"),
            ),
          )
          .limit(1);
        if (pending.length > 0) {
          return { ok: false, code: "pending_exists" };
        }

        await tx.insert(roleChangeProposals).values({
          id,
          proposerSub: actor,
          subjectSub: subject,
          fromRoles: [...fromRoles],
          toRoles: [...toRoles],
          state: "pending",
          createdAt,
          // The three decision columns stay NULL together: this proposal is made, not decided,
          // and the database refuses any part of that set on its own.
        });

        return { ok: true, id, subjectSub: subject, fromRoles, toRoles };
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    if (sqlStateOf(error) === "23505") {
      // The partial unique index: another admin proposed a change about the same person while
      // this transaction was in flight. Normal operation, so nothing goes to stderr.
      return { ok: false, code: "pending_exists" };
    }
    diagnose("propose", error);
    return UNAVAILABLE;
  }
}

/**
 * The roles a change would install, or the code that says why it would not be a change.
 *
 * A string rather than a thrown error so that the caller keeps one `return` per refusal, and
 * exhaustively: every outcome of this function is in `ProposeRoleChangeResult`.
 */
function targetRoles(
  fromRoles: readonly string[],
  change: { readonly kind: RoleChangeKind; readonly remaining?: RemainingRole },
): readonly string[] | "already_admin" | "not_admin" | "unchanged" {
  if (change.kind === "grant") {
    if (holdsAdmin(fromRoles)) {
      return "already_admin";
    }
    return [...new Set([...fromRoles, "admin"])].sort();
  }
  if (!holdsAdmin(fromRoles)) {
    return "not_admin";
  }
  const kept = change.remaining;
  if (kept === undefined) {
    return "unchanged";
  }
  // Exactly what the proposer named, not "whatever was there minus admin": a revocation that
  // quietly kept an `operator` nobody mentioned would be a different change from the one approved.
  const next = [kept];
  return sameRoles(fromRoles, next) ? "unchanged" : next;
}

/** Two role lists as sets. Both sides come from `knownRoles`, so this is an element comparison. */
function sameRoles(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((role, index) => role === right[index]);
}

/**
 * What a transaction that writes to this register but **not** to the audit chain owes before it
 * reads anything: its timeouts, and nothing else.
 *
 * Separate from `beginChainWrite` on purpose. That one takes `audit_chain_lock` first, which is
 * right for a writer that appends an entry and wrong for one that does not: the lock serialises
 * every audit write in the deployment, and a proposal or a withdrawal has no entry to serialise.
 */
async function beginRegisterWrite(tx: DatabaseTransaction): Promise<void> {
  const timeout = sql.raw(`'${String(CHAIN_WRITE_TIMEOUT_MS)}ms'`);
  await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
  await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);
}

export type DecideRoleChangeInput = {
  readonly actorSub: string;
  readonly actorRoles: readonly string[];
  readonly proposalId: unknown;
};

export type ApproveRoleChangeResult =
  | {
      readonly ok: true;
      readonly subjectSub: string;
      readonly fromRoles: readonly string[];
      readonly toRoles: readonly string[];
    }
  | { readonly ok: false; readonly code: "forbidden" }
  | { readonly ok: false; readonly code: "not_found" }
  /** Somebody has decided it. A decision is final, so there is nothing to redo. */
  | { readonly ok: false; readonly code: "already_decided" }
  /** The proposer may not be the approver. Four eyes means two people. */
  | { readonly ok: false; readonly code: "self_approval" }
  /** Nobody decides a change to their own roles, whichever direction it goes in. */
  | { readonly ok: false; readonly code: "subject" }
  | { readonly ok: false; readonly code: "subject_inactive" }
  /** The subject's roles have moved since this was proposed; see below. */
  | { readonly ok: false; readonly code: "stale" }
  | { readonly ok: false; readonly code: "last_admin" }
  | { readonly ok: false; readonly code: "unavailable" };

/**
 * Approves a pending proposal: moves the subject's roles and records it, or does neither.
 *
 * **One transaction, and the row locks are the guard.** The proposal is read `FOR UPDATE`, the
 * subject after it, and both writes and the audit entry follow while this transaction holds them.
 * Two admins pressing Approve at the same moment therefore queue: the second waits at the read,
 * sees the decision that landed and is told the proposal is already decided — rather than writing
 * a second approval and having the update trigger refuse it, which would report a change that did
 * in fact happen as a register that did not answer. This is `./policy-register`'s reasoning, and
 * the same reason it runs at read committed: the row lock provides the mutual exclusion, and
 * serializable would turn the loser's wait into a serialization failure.
 *
 * **`stale` is why `from_roles` is stored at all.** An approver agrees to a transition — these
 * roles becoming those — and if the subject's roles have moved since, installing `to_roles` would
 * append a `role_changed` entry describing a change nobody approved. The partial unique index
 * makes two live proposals about one person impossible, so this is reachable only when a decided
 * proposal has already moved them; the answer is to propose again from where they now are.
 *
 * **The subject never decides.** Four eyes is about the two people acting, and for a demotion the
 * person being demoted is not one of them: they could otherwise approve nothing and withdraw
 * everything.
 *
 * Never throws. Every failure is a code, and no code carries a value from a row.
 */
export async function approveRoleChange(
  deps: RoleChangeDeps,
  input: DecideRoleChangeInput,
): Promise<ApproveRoleChangeResult> {
  const gate = decideGate(input);
  if (typeof gate === "string") {
    return { ok: false, code: gate };
  }
  const now = instantOf(deps.clock);
  if (now === undefined) {
    return UNAVAILABLE;
  }
  const { actor, id } = gate;
  const decidedAt = new Date(now);

  try {
    return await deps.db.transaction(
      async (tx): Promise<ApproveRoleChangeResult> => {
        // This one appends an entry, so the chain lock comes first, before any SELECT freezes the
        // snapshot: writers then queue for the chain head instead of one of them rolling back.
        await beginChainWrite(tx);

        const actors = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, actor))
          .limit(1);
        const live = actors[0];
        const liveRoles = live === undefined ? undefined : knownRoles(live.roles);
        if (live?.active !== true || liveRoles === undefined || !holdsAdmin(liveRoles)) {
          return { ok: false, code: "forbidden" };
        }

        const rows = await tx
          .select({
            proposerSub: roleChangeProposals.proposerSub,
            subjectSub: roleChangeProposals.subjectSub,
            fromRoles: roleChangeProposals.fromRoles,
            toRoles: roleChangeProposals.toRoles,
            state: roleChangeProposals.state,
          })
          .from(roleChangeProposals)
          .where(eq(roleChangeProposals.id, id))
          .limit(1)
          .for("update");
        const proposal = rows[0];
        if (proposal === undefined) {
          return { ok: false, code: "not_found" };
        }
        if (proposal.state !== "pending") {
          return { ok: false, code: "already_decided" };
        }
        // Both are refused by the database too, and both are told apart here: an admin who pressed
        // Approve on their own proposal has made a different mistake from one who pressed it on a
        // change to themselves, and a constraint violation says neither.
        if (proposal.proposerSub === actor) {
          return { ok: false, code: "self_approval" };
        }
        if (proposal.subjectSub === actor) {
          return { ok: false, code: "subject" };
        }
        const fromRoles = knownRoles(proposal.fromRoles);
        const toRoles = knownRoles(proposal.toRoles);
        if (fromRoles === undefined || toRoles === undefined) {
          // A proposal this build cannot read both sides of is not one to apply.
          return UNAVAILABLE;
        }

        const subjects = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, proposal.subjectSub))
          .limit(1)
          .for("update");
        const subject = subjects[0];
        if (subject === undefined) {
          return { ok: false, code: "not_found" };
        }
        if (!subject.active) {
          return { ok: false, code: "subject_inactive" };
        }
        const current = knownRoles(subject.roles);
        if (current === undefined || !sameRoles(current, fromRoles)) {
          return { ok: false, code: "stale" };
        }

        if (holdsAdmin(fromRoles) && !holdsAdmin(toRoles)) {
          // Asked again under this lock, where the write happens. **Unreachable here, and said so
          // rather than presented as a defence:** the approver is an active admin by the read
          // above and is not the subject by the check before it, so an admin always remains an
          // approval. What reaches `last_admin` is the propose path, where the subject may be the
          // actor. It is kept because this is the transaction that moves the roles, and a count
          // taken anywhere else is a count about a moment that has already passed.
          const others = await otherActiveAdmins(tx, proposal.subjectSub);
          if (others === undefined) {
            return UNAVAILABLE;
          }
          if (others < 1) {
            return { ok: false, code: "last_admin" };
          }
        }

        // `roles` alone, which migration `0009` is what permits. The guard still raises on every
        // other column, so this statement cannot carry anything else with it.
        const moved = await tx
          .update(operatorMemberships)
          .set({ roles: [...toRoles] })
          .where(
            and(
              eq(operatorMemberships.sub, proposal.subjectSub),
              eq(operatorMemberships.active, true),
            ),
          )
          .returning({ sub: operatorMemberships.sub });
        if (moved.length !== 1) {
          throw new PostWriteRefusal({ ok: false, code: "subject_inactive" });
        }

        const decided = await tx
          .update(roleChangeProposals)
          .set({ state: "approved", approverSub: actor, decidedAt })
          .where(and(eq(roleChangeProposals.id, id), eq(roleChangeProposals.state, "pending")))
          .returning({ id: roleChangeProposals.id });
        if (decided.length !== 1) {
          throw new PostWriteRefusal({ ok: false, code: "already_decided" });
        }

        // The same appender, the same chain and the same lock as an agent's tool call, so one
        // verification covers both in the order they happened. Both sides of the change, because
        // a trail naming only the new roles could not show what was given up.
        await appendOperatorEvent(
          tx,
          buildOperatorEvent({
            kind: "role_changed",
            operatorSub: actor,
            outcome: "success",
            subjectSub: proposal.subjectSub,
            fromRoles,
            toRoles,
            now: () => now,
          }),
        );

        return { ok: true, subjectSub: proposal.subjectSub, fromRoles, toRoles };
      },
      // Read committed, which is the default and the right level here: the row locks provide the
      // mutual exclusion, and the audit appender's own duplicate-key guard covers the chain head.
      { isolationLevel: "read committed" },
    );
  } catch (error) {
    if (error instanceof PostWriteRefusal) {
      // Our own decision, not a failure: rolled back on purpose, and nothing to diagnose.
      return error.result;
    }
    diagnose("approve", error);
    return UNAVAILABLE;
  }
}

export type CancelRoleChangeResult =
  | { readonly ok: true; readonly subjectSub: string }
  | { readonly ok: false; readonly code: "forbidden" }
  | { readonly ok: false; readonly code: "not_found" }
  | { readonly ok: false; readonly code: "already_decided" }
  /** The person a proposal is about does not get to withdraw it; see below. */
  | { readonly ok: false; readonly code: "subject" }
  | { readonly ok: false; readonly code: "unavailable" };

/**
 * Withdraws a pending proposal.
 *
 * Any active admin may, **except the person it is about.** That exception is the point: a demotion
 * its own subject could withdraw is a veto, and one admin would then keep `admin` indefinitely
 * against another admin's proposal — four eyes defeated by the simpler of the two buttons. The
 * proposer may withdraw their own, which is why the schema's four-eyes CHECK covers `approver_sub`
 * and not this: `cancelled_by` is a separate column for exactly that reason.
 *
 * No audit entry, because no event kind exists for a withdrawal — so no chain lock either, and
 * `cancelled_by` is the only record of who did it. Said plainly in the limits rather than papered
 * over: the proposal is still in the register, still naming both people and both role sets.
 *
 * Never throws. Every failure is a code, and no code carries a value from a row.
 */
export async function cancelRoleChange(
  deps: RoleChangeDeps,
  input: DecideRoleChangeInput,
): Promise<CancelRoleChangeResult> {
  const gate = decideGate(input);
  if (typeof gate === "string") {
    return { ok: false, code: gate };
  }
  const now = instantOf(deps.clock);
  if (now === undefined) {
    return UNAVAILABLE;
  }
  const { actor, id } = gate;
  const decidedAt = new Date(now);

  try {
    return await deps.db.transaction(
      async (tx): Promise<CancelRoleChangeResult> => {
        await beginRegisterWrite(tx);

        const actors = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, actor))
          .limit(1);
        const live = actors[0];
        const liveRoles = live === undefined ? undefined : knownRoles(live.roles);
        if (live?.active !== true || liveRoles === undefined || !holdsAdmin(liveRoles)) {
          return { ok: false, code: "forbidden" };
        }

        const rows = await tx
          .select({
            subjectSub: roleChangeProposals.subjectSub,
            state: roleChangeProposals.state,
          })
          .from(roleChangeProposals)
          .where(eq(roleChangeProposals.id, id))
          .limit(1)
          .for("update");
        const proposal = rows[0];
        if (proposal === undefined) {
          return { ok: false, code: "not_found" };
        }
        if (proposal.state !== "pending") {
          return { ok: false, code: "already_decided" };
        }
        if (proposal.subjectSub === actor) {
          return { ok: false, code: "subject" };
        }

        const withdrawn = await tx
          .update(roleChangeProposals)
          .set({ state: "cancelled", cancelledBy: actor, decidedAt })
          .where(and(eq(roleChangeProposals.id, id), eq(roleChangeProposals.state, "pending")))
          .returning({ subjectSub: roleChangeProposals.subjectSub });
        const row = withdrawn[0];
        if (row === undefined) {
          return { ok: false, code: "already_decided" };
        }
        return { ok: true, subjectSub: row.subjectSub };
      },
      { isolationLevel: "read committed" },
    );
  } catch (error) {
    diagnose("cancel", error);
    return UNAVAILABLE;
  }
}

/**
 * What approve and withdraw check identically, before either touches the register: the caller is
 * an admin, their address is one this register can hold, and the id is one this console could have
 * minted.
 *
 * A malformed id answers `not_found`, the same as an id the register does not hold: to an admin
 * both mean "there is no such proposal", and a second code would only tell a stale page apart from
 * an edited one. `./invite-link` makes the same call for the same reason.
 */
function decideGate(
  input: DecideRoleChangeInput,
): { readonly actor: string; readonly id: string } | "forbidden" | "not_found" {
  if (!input.actorRoles.includes("admin")) {
    return "forbidden";
  }
  const actor = canonicalSubject(input.actorSub);
  if (actor === undefined) {
    return "forbidden";
  }
  const id = input.proposalId;
  if (typeof id !== "string" || !ID_PATTERN.test(id)) {
    return "not_found";
  }
  return { actor, id };
}
