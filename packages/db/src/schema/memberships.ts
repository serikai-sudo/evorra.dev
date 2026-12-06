import { sql } from "drizzle-orm";
import { check, pgTable, primaryKey, text } from "drizzle-orm/pg-core";

import { msPrecision, msTimestamp, oneOf } from "./agent-columns";
import { workspaces } from "./workspaces";

/**
 * Who may act in a workspace, and as what. The primary key is the pair, so one person holds one
 * role per workspace and the same person can hold different roles in two of them.
 *
 * `user_sub` must already be lowercase and NFC-composed, for the reason step 20a found in the
 * operator register: a role check is a comparison of two such strings, and `a@bank.example` versus
 * `A@bank.example` would be two memberships of one person — so a person removed from a workspace
 * could still be in it under the other spelling. The check **rejects** a non-canonical spelling
 * rather than folding it, so nothing below has to re-decide what was meant.
 *
 * No foreign key to `operator_accounts`: those are the bank's security officers who change the
 * access policy (domain 20), and a workspace member is whoever builds agents. Coupling the two
 * would make every agent builder an operator of the policy register. The step that creates
 * workspace users gives this column its reference.
 */
export const memberships = pgTable(
  "memberships",
  {
    workspaceId: text("workspace_id")
      .notNull()
      // No cascade: a membership is not deleted by deleting a tenant, because a tenant is
      // suspended rather than deleted (`workspaces.status`).
      .references(() => workspaces.id),
    /** The person's stable identity, in exactly one spelling. */
    userSub: text("user_sub").notNull(),
    role: text("role").notNull(),
    createdAt: msTimestamp("created_at"),
  },
  (table) => [
    primaryKey({ columns: [table.workspaceId, table.userSub] }),
    check(
      "memberships_role_known",
      oneOf(table.role, ["owner", "admin", "editor", "operator", "viewer"]),
    ),
    // One identity, one spelling. `lower` and `normalize` are immutable and allowed in a CHECK.
    check(
      "memberships_user_sub_canonical",
      sql`length(${table.userSub}) between 1 and 256
        and ${table.userSub} = lower(${table.userSub})
        and ${table.userSub} = normalize(${table.userSub}, NFC)
        and ${table.userSub} !~ '[[:space:]]'`,
    ),
    msPrecision("memberships_created_at_ms", table.createdAt),
  ],
).enableRLS();

export type MembershipRow = typeof memberships.$inferSelect;
export type NewMembershipRow = typeof memberships.$inferInsert;
