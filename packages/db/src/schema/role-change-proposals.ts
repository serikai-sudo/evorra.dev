import { sql } from "drizzle-orm";
import {
  foreignKey,
  check,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";

import { msPrecision, msTimestamp, oneOf } from "./agent-columns";
import { operatorAccounts } from "./operator-accounts";

import { workspaceColumn } from "./workspace-access";
import { operatorMemberships } from "./operator-memberships";

/**
 * Proposals to change who holds `admin` (feature 4).
 *
 * Until this table, `admin` could not be created from the console at all, and the two reasons were
 * both deliberate. An invitation's `roles` CHECK admits only reviewer and operator, because a
 * one-time link is claimed by somebody nobody is watching. And `operator_accounts_guard_update`
 * raised on any UPDATE that named `roles`, so there was no path at all. Apart from the admin
 * seeded by whoever installed the deployment, there were no admins and no way to make one — which
 * also meant the four-eyes rule on policy versions rested on an assumption nobody could satisfy:
 * a second admin had to exist already.
 *
 * A row here is one admin's proposal, and approval by a **second** admin is what moves the
 * subject's roles. Four eyes is a column constraint and not only a code path:
 * `role_change_proposals_four_eyes` refuses an approver equal to the proposer, exactly as
 * `policy_versions_four_eyes` does, so no amount of application error lets one person grant
 * themselves an accomplice.
 *
 * **What the schema cannot say.** Migration 0009 has to let `roles` change at all, so the register
 * no longer refuses a bare role UPDATE by itself: the guarantee is this table's CHECK plus the one
 * writer in `apps/control-plane/src/lib/role-change-register.ts`. A trigger consulting this table
 * from `operator_accounts` could close that, at the cost of coupling the two; it is not this step.
 *
 * **Append-only in the directions that matter**, as `operator_invites` is: DELETE is swallowed,
 * TRUNCATE raises, and UPDATE may touch `state`, `approver_sub`, `cancelled_by` and `decided_at`
 * alone — and only while the row is still pending, because a decision is final, the rule
 * `policy_versions` holds about an approval. A `to_roles` an UPDATE could rewrite would be an
 * approval of something nobody proposed.
 *
 * There is no `'expired'` state and no sweeper: a proposal is pending until somebody decides it.
 */
export const roleChangeProposals = pgTable(
  "role_change_proposals",
  {
    workspaceId: workspaceColumn(),
    /** `rc_` and 16 random bytes in base64url. Assigned by the writer, like every id here. */
    id: text("id").primaryKey(),
    /**
     * The admin who proposed it. No cascade: a proposal keeps naming its author after that author
     * is deactivated, exactly as a policy version and an invitation do.
     */
    proposerSub: text("proposer_sub")
      .notNull()
      .references(() => operatorAccounts.sub),
    /** Whose roles would move. An account, not an address: this is not an invitation. */
    subjectSub: text("subject_sub")
      .notNull()
      .references(() => operatorAccounts.sub),
    /**
     * The subject's roles when the proposal was made, read under a row lock rather than submitted.
     * The approver agrees to a transition, so approval re-reads this and refuses a subject whose
     * roles have since moved: installing a different change would make the `role_changed` entry a
     * record of something nobody approved.
     */
    fromRoles: jsonb("from_roles").notNull(),
    /** The roles approval would install. Non-empty, as `operator_accounts.roles` must be. */
    toRoles: jsonb("to_roles").notNull(),
    state: text("state").notNull().default("pending"),
    /** The second admin, once one has approved. NULL while the proposal is pending. */
    approverSub: text("approver_sub").references(() => operatorAccounts.sub),
    /**
     * Who withdrew it, if anybody did. A separate column from `approver_sub` because the four-eyes
     * CHECK applies to approval and must not apply here: the proposer may withdraw their own
     * proposal, and the subject may not withdraw one about themselves. No audit event kind exists
     * for a withdrawal, so this column is the only record of who made it.
     */
    cancelledBy: text("cancelled_by").references(() => operatorAccounts.sub),
    createdAt: msTimestamp("created_at"),
    /** When it stopped being pending, either way. A CHECK ties that to `state`. */
    decidedAt: timestamp("decided_at", { withTimezone: true, mode: "date" }),
  },
  (table) => [
    foreignKey({
      name: "role_change_proposals_proposerSub_member_fk",
      columns: [table.workspaceId, table.proposerSub],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    foreignKey({
      name: "role_change_proposals_subjectSub_member_fk",
      columns: [table.workspaceId, table.subjectSub],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    foreignKey({
      name: "role_change_proposals_approverSub_member_fk",
      columns: [table.workspaceId, table.approverSub],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    foreignKey({
      name: "role_change_proposals_cancelledBy_member_fk",
      columns: [table.workspaceId, table.cancelledBy],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    /**
     * One live proposal per person. Partial, because an approved or cancelled proposal must stay
     * in the table and must not block a later one — so this cannot be a plain unique constraint.
     * It is also what keeps two approved proposals from racing to install different role sets on
     * one account; the writer checks under its lock too, and this is what holds on a tie.
     */
    uniqueIndex("role_change_proposals_pending_subject_key")
      .on(table.workspaceId, table.subjectSub)
      .where(sql`${table.state} = 'pending'`),
    check("role_change_proposals_id_shape", sql`${table.id} ~ '^rc_[A-Za-z0-9_-]{22}$'`),
    // One identity, one spelling: the rule `operator_accounts`, `operator_invites` and
    // `memberships` all hold. Four eyes is decided by comparing two of these strings, so one human
    // must not be able to arrive as two.
    check(
      "role_change_proposals_proposer_canonical",
      sql`length(${table.proposerSub}) between 1 and 256
        and ${table.proposerSub} = lower(${table.proposerSub})
        and ${table.proposerSub} = normalize(${table.proposerSub}, NFC)
        and ${table.proposerSub} !~ '[[:space:]]'`,
    ),
    check(
      "role_change_proposals_subject_canonical",
      sql`length(${table.subjectSub}) between 1 and 256
        and ${table.subjectSub} = lower(${table.subjectSub})
        and ${table.subjectSub} = normalize(${table.subjectSub}, NFC)
        and ${table.subjectSub} !~ '[[:space:]]'`,
    ),
    // Both sides mirror `operator_accounts.roles`. Containment rather than a subquery, which
    // PostgreSQL refuses in a CHECK.
    check(
      "role_change_proposals_from_roles_known",
      sql`jsonb_typeof(${table.fromRoles}) = 'array'
        and jsonb_array_length(${table.fromRoles}) between 1 and 3
        and ${table.fromRoles} <@ '["reviewer", "operator", "admin"]'::jsonb`,
    ),
    check(
      "role_change_proposals_to_roles_known",
      sql`jsonb_typeof(${table.toRoles}) = 'array'
        and jsonb_array_length(${table.toRoles}) between 1 and 3
        and ${table.toRoles} <@ '["reviewer", "operator", "admin"]'::jsonb`,
    ),
    // A proposal that changes nothing is not a proposal, and approving one would append a
    // `role_changed` entry describing no change.
    check("role_change_proposals_roles_differ", sql`${table.fromRoles} <> ${table.toRoles}`),
    check(
      "role_change_proposals_state_known",
      oneOf(table.state, ["pending", "approved", "cancelled"]),
    ),
    // Four eyes, enforced by the database: nobody approves their own proposal.
    check(
      "role_change_proposals_four_eyes",
      sql`${table.approverSub} is null or ${table.approverSub} <> ${table.proposerSub}`,
    ),
    // Each decision and its maker are one fact in two columns. "Approved by nobody" and
    // "withdrawn by nobody" are not states.
    check(
      "role_change_proposals_approver_matches_state",
      sql`(${table.state} = 'approved') = (${table.approverSub} is not null)`,
    ),
    check(
      "role_change_proposals_cancelled_by_matches_state",
      sql`(${table.state} = 'cancelled') = (${table.cancelledBy} is not null)`,
    ),
    check(
      "role_change_proposals_decided_at_matches_state",
      sql`(${table.state} = 'pending') = (${table.decidedAt} is null)`,
    ),
    msPrecision("role_change_proposals_created_at_ms", table.createdAt),
    msPrecision("role_change_proposals_decided_at_ms", table.decidedAt),
  ],
).enableRLS();

export type NewRoleChangeProposalRow = typeof roleChangeProposals.$inferInsert;
export type RoleChangeProposalRow = typeof roleChangeProposals.$inferSelect;
