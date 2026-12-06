import { sql } from "drizzle-orm";
import {
  foreignKey,
  check,
  customType,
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

/** `bytea` <-> `Uint8Array`, as in `audit-events.ts` and `policy-versions.ts`. */
const bytea = customType<{ data: Uint8Array; driverData: Buffer }>({
  dataType: () => "bytea",
  toDriver: (value) => Buffer.from(value),
  fromDriver: (value) => new Uint8Array(value),
});

/**
 * One-time invitations to become an operator of this deployment.
 *
 * The table exists so that creating an operator does not require anybody to know that operator's
 * credentials. Before it, the one path to a new account had an admin type the first password and
 * read the TOTP seed off a screen, which left the creator able to act as the person they had just
 * created — so the console refused to grant anything but `reviewer`, and four-eyes rested on a
 * convention. Here the admin mints a link and learns nothing else: the invitee chooses their own
 * password and enrols their own authenticator, and only then does the account exist.
 *
 * **The link is not stored.** `token_hash` is SHA-256 of the token, and the token itself is
 * returned to the admin once and never written anywhere — not to this table, not to a log, not to
 * a query string. Reading every row of this table does not let anyone claim an invitation.
 *
 * **`admin` is not invitable, and the CHECK is why.** `roles <@ '["reviewer","operator"]'`
 * refuses it in the database, so a bug in an action, a hand-written INSERT or a future caller
 * cannot hand out full rights through a path whose whole point is that nobody is watching the
 * other end of it.
 *
 * **Append-only in the directions that matter**, as `inbox_events` is: DELETE is swallowed,
 * TRUNCATE raises, and UPDATE is allowed for `state` and `claimed_at` alone (migration 0008).
 * An invitation that was issued stays issued — the record of who invited whom is the audit
 * chain's counterpart — and a `token_hash` an UPDATE could rewrite would be a one-time link with
 * a way around it.
 *
 * There is no `'expired'` state: expiry is `expires_at` against the clock, so an invitation
 * cannot be two things at once, and nothing has to sweep the table to keep the column true.
 */
export const operatorInvites = pgTable(
  "operator_invites",
  {
    workspaceId: workspaceColumn(),
    /** `inv_` and 16 random bytes in base64url. Assigned by the writer, like every id here. */
    id: text("id").primaryKey(),
    /** The address invited, in exactly one spelling. Becomes `operator_accounts.sub` on claim. */
    sub: text("sub").notNull(),
    /** The roles the claimed account will hold; a non-empty subset of reviewer/operator. */
    roles: jsonb("roles").notNull(),
    /** SHA-256 of the one-time token. The token is never stored. */
    tokenHash: bytea("token_hash").notNull(),
    /**
     * The admin who issued it. No cascade: an invitation keeps naming its author after that
     * author is deactivated, exactly as a policy version does.
     */
    invitedBy: text("invited_by")
      .notNull()
      .references(() => operatorAccounts.sub),
    state: text("state").notNull().default("pending"),
    createdAt: msTimestamp("created_at"),
    /** Set by the writer from its own clock plus the deployment's invite lifetime. */
    expiresAt: timestamp("expires_at", { withTimezone: true, mode: "date" }).notNull(),
    /** When it was claimed, and NULL until it is. A CHECK ties that to `state`. */
    claimedAt: timestamp("claimed_at", { withTimezone: true, mode: "date" }),
  },
  (table) => [
    foreignKey({
      name: "operator_invites_invitedBy_member_fk",
      columns: [table.workspaceId, table.invitedBy],
      foreignColumns: [operatorMemberships.workspaceId, operatorMemberships.sub],
    }),
    uniqueIndex("operator_invites_token_hash_key").on(table.tokenHash),
    /**
     * One live invitation per address. Partial, because a claimed or revoked invitation must stay
     * in the table and must not block a later one — so this cannot be a plain unique constraint.
     * The writer also checks under the chain lock; this is what holds when two writers race.
     */
    uniqueIndex("operator_invites_pending_sub_key")
      .on(table.workspaceId, table.sub)
      .where(sql`${table.state} = 'pending'`),
    check("operator_invites_id_shape", sql`${table.id} ~ '^inv_[A-Za-z0-9_-]{22}$'`),
    // One identity, one spelling: the same rule `operator_accounts` and `memberships` hold, for
    // the same reason. Four eyes is decided by comparing two of these strings, so one human must
    // not be able to arrive as two.
    check(
      "operator_invites_sub_canonical",
      sql`length(${table.sub}) between 1 and 256
        and ${table.sub} = lower(${table.sub})
        and ${table.sub} = normalize(${table.sub}, NFC)
        and ${table.sub} !~ '[[:space:]]'`,
    ),
    // `admin` is absent on purpose; see the note above. Containment rather than a subquery,
    // which PostgreSQL refuses in a CHECK.
    check(
      "operator_invites_roles_invitable",
      sql`jsonb_typeof(${table.roles}) = 'array'
        and jsonb_array_length(${table.roles}) between 1 and 2
        and ${table.roles} <@ '["reviewer", "operator"]'::jsonb`,
    ),
    check("operator_invites_token_hash_length", sql`octet_length(${table.tokenHash}) = 32`),
    check("operator_invites_state_known", oneOf(table.state, ["pending", "claimed", "revoked"])),
    // An invitation that expired before it was issued could never be claimed and would mean the
    // writer's clock or lifetime is wrong, which is worth refusing rather than storing.
    check("operator_invites_expires_after_created", sql`${table.expiresAt} > ${table.createdAt}`),
    // Claimed and unclaimed are one fact in two columns; "claimed with no instant" is not a state.
    check(
      "operator_invites_claimed_at_matches_state",
      sql`(${table.state} = 'claimed') = (${table.claimedAt} is not null)`,
    ),
    msPrecision("operator_invites_created_at_ms", table.createdAt),
    msPrecision("operator_invites_expires_at_ms", table.expiresAt),
    msPrecision("operator_invites_claimed_at_ms", table.claimedAt),
  ],
).enableRLS();

export type NewOperatorInviteRow = typeof operatorInvites.$inferInsert;
export type OperatorInviteRow = typeof operatorInvites.$inferSelect;
