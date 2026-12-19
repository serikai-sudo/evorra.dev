import { sql } from "drizzle-orm";
import { check, pgTable, text, timestamp, uniqueIndex } from "drizzle-orm/pg-core";

import { msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { workspaces } from "./workspaces";

/**
 * The five states an application passes through. The three groups below partition this list, so a
 * sixth state cannot be added without deciding which group it joins.
 */
const STATES = ["submitted", "collecting", "decided", "provisioned", "archived"] as const;

/** Still in play: exactly the states the partial unique index covers. */
/**
 * Every state in which an application still speaks for its address: open, decided or provisioned.
 * Only `archived` lets the address apply again. Widened from `submitted` and `collecting` by 0019,
 * when submission began to decide an application at once: a decided row that released its address
 * would let an approved company apply for a second workspace and a declined one apply again.
 */
const HELD_STATES = ["submitted", "collecting", "decided", "provisioned"] as const;

/** Carries an outcome. Named once because both halves of one CHECK compare against it. */
const DECIDED_STATES = ["decided", "provisioned"] as const;

const DECISION_OUTCOMES = [
  "auto_approve",
  "auto_decline",
  "manual_approve",
  "manual_decline",
] as const;

/** The outcomes a provisioned workspace may follow from. */
const APPROVALS = ["auto_approve", "manual_approve"] as const;

/**
 * Applications from outside this deployment to become a tenant of it.
 *
 * `operator_invites` (0008) and this table look alike and answer opposite questions. An invitation
 * is an inward door: somebody who already runs this deployment names an address and hands it rights
 * here. An application is an outward one — a company nobody here has met asks for a workspace, and
 * the deployment decides. So the applicant is not an operator, there is deliberately no foreign key
 * to `operator_accounts`, and nothing in this table can name a role: approving an application
 * provisions a tenant and never mints a platform operator. `operator_invites_roles_invitable`
 * refuses `admin` with a CHECK because that path has a column that could carry it; here the
 * equivalent protection is that no such column exists.
 *
 * **Five states, because the decision takes time and the waiting is observable.** `submitted` is
 * the application as it arrived; `collecting` is the window in which signals about the applicant
 * are gathered; `decided` carries the outcome, approval or refusal; `provisioned` is an approval
 * that has become a workspace; `archived` is an application that expired before anybody decided.
 * There is no `'expired'` state, for the reason 0008 gives: expiry is `expires_at` against the
 * clock, so an application cannot be two things at once and nothing has to sweep the table to keep
 * a column true.
 *
 * **The outcome is three columns under one CHECK, not three states.** `decided_at`,
 * `decision_outcome` and `provisioned_workspace_id` answer when, what and where, and
 * `tenant_applications_decided_at_matches_state` makes them one fact: a decided row carries an
 * instant and an outcome, an undecided row carries neither, and "decided with no outcome" is not a
 * state this table can hold. Splitting the outcome into states instead — `auto_declined`,
 * `manually_approved` and the rest — would multiply the machine by four and still need a column
 * for the instant.
 *
 * A consequence worth stating, because the CHECK enforces it: **a decided application cannot be
 * archived.** `archived` lies outside `('decided', 'provisioned')`, so an archived row has no
 * instant and no outcome. That is the intended shape. A refused application's terminal record is
 * `decided` with `auto_decline` or `manual_decline`, and archiving it would erase the refusal, so
 * `archived` means only "expired, never decided".
 *
 * **Append-only, because a refusal is evidence.** DELETE is swallowed, TRUNCATE raises, and UPDATE
 * is allowed for the four columns a decision writes (migration 0012). A company that was turned
 * away, or whose application ran out of time, stays in the register: the question "did you ever
 * refuse anyone, and on what" has an answer only while the answer cannot be removed. An identifying
 * column an UPDATE could rewrite — the legal name, the registration number, the slug asked for —
 * would be an application claiming something other than what was submitted.
 *
 * **One application per address until it is archived, and the index is partial for that reason.**
 * An archived row must stay in the table and must not block a later attempt, so this cannot be a
 * plain unique constraint: `tenant_applications_active_applicant_key` covers every state but
 * `archived` (0019; 0012 covered `submitted` and `collecting` alone).
 *
 * **The registration number is checked by type, not globally.** `kz_bin` is twelve digits and the
 * database says so, because a Kazakh BIN of the wrong length is a typo rather than a foreign
 * format. `generic` carries whatever the applicant's jurisdiction issues and is bounded by
 * `safeText` alone, so the first non-KZ client needs no migration — and opening that door does not
 * loosen the twelve digits for the clients already through it.
 */
export const tenantApplications = pgTable(
  "tenant_applications",
  {
    /** `app_` and 16 random bytes in base64url. Assigned by the writer, like every id here. */
    id: text("id").primaryKey(),
    /** The address that applied, in exactly one spelling. Not an operator of this deployment. */
    applicantSub: text("applicant_sub").notNull(),
    orgLegalName: text("org_legal_name").notNull(),
    /** ISO 3166-1 alpha-2, upper case: the jurisdiction whose register issued the identifier. */
    orgCountry: text("org_country").notNull(),
    orgIdentifierType: text("org_identifier_type").notNull(),
    orgIdentifierValue: text("org_identifier_value").notNull(),
    /**
     * The workspace id asked for, in the shape `workspaces.id` accepts. Asked for, not reserved:
     * two applications may name the same slug and the one that provisions first takes it.
     */
    requestedWorkspaceSlug: text("requested_workspace_slug").notNull(),
    state: text("state").notNull().default("submitted"),
    /** What was decided, and NULL until something was. A CHECK ties it to `state`. */
    decisionOutcome: text("decision_outcome"),
    /** When it was decided, and NULL until it was. The same CHECK ties it to `state`. */
    decidedAt: timestamp("decided_at", { withTimezone: true, mode: "date" }),
    /**
     * The workspace an approval became. No cascade, as everywhere here: a tenant is suspended
     * rather than deleted (`workspaces.status`). The column needs no slug CHECK of its own — the
     * foreign key already restricts it to a row that passed `workspaces_id_slug`.
     */
    provisionedWorkspaceId: text("provisioned_workspace_id").references(() => workspaces.id),
    createdAt: msTimestamp("created_at"),
    /** Set by the writer from its own clock: the database has no lifetime of its own to apply. */
    expiresAt: timestamp("expires_at", { withTimezone: true, mode: "date" }).notNull(),
  },
  (table) => [
    /**
     * One application per address until it is archived. Partial, because an archived row must
     * stay in the table and must not block a later attempt, so this cannot be a plain unique
     * constraint. A decided or provisioned row holds the address: submission decides at once, and
     * releasing the address on a decision would let it apply again within the second (0019).
     */
    uniqueIndex("tenant_applications_active_applicant_key")
      .on(table.applicantSub)
      .where(oneOf(table.state, HELD_STATES)),
    check("tenant_applications_id_shape", sql`${table.id} ~ '^app_[A-Za-z0-9_-]{22}$'`),
    // One identity, one spelling: the rule `operator_accounts`, `operator_invites` and
    // `memberships` all hold. The partial index above decides whether an address already has a
    // live application by comparing two of these strings, so one applicant must not be able to
    // arrive as two.
    check(
      "tenant_applications_applicant_sub_canonical",
      sql`length(${table.applicantSub}) between 1 and 256
        and ${table.applicantSub} = lower(${table.applicantSub})
        and ${table.applicantSub} = normalize(${table.applicantSub}, NFC)
        and ${table.applicantSub} !~ '[[:space:]]'`,
    ),
    safeText("tenant_applications_org_legal_name_shape", table.orgLegalName, 256),
    // The anchored pattern is the length bound as well, so there is no second predicate to drift.
    check("tenant_applications_org_country_iso", sql`${table.orgCountry} ~ '^[A-Z]{2}$'`),
    check(
      "tenant_applications_org_identifier_type_known",
      oneOf(table.orgIdentifierType, ["kz_bin", "generic"]),
    ),
    safeText("tenant_applications_org_identifier_value_shape", table.orgIdentifierValue, 64),
    // Conditional on purpose: a Kazakh BIN of the wrong length is a typo, while `generic` carries
    // whatever a future jurisdiction issues. Opening that door does not loosen these twelve digits.
    check(
      "tenant_applications_kz_bin_digits",
      sql`(${table.orgIdentifierType} <> 'kz_bin') or (${table.orgIdentifierValue} ~ '^[0-9]{12}$')`,
    ),
    // `SLUG_PATTERN` and `SLUG_MAX_LENGTH` from ../slug.ts, restated in SQL exactly as
    // `workspaces_id_slug` restates them: an application must not be able to ask for a slug the
    // workspace table would refuse, which would be an approval that cannot be provisioned.
    check(
      "tenant_applications_requested_workspace_slug",
      sql`${table.requestedWorkspaceSlug} ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length(${table.requestedWorkspaceSlug}) <= 63`,
    ),
    check("tenant_applications_state_known", oneOf(table.state, STATES)),
    check(
      "tenant_applications_decision_outcome_known",
      sql`${table.decisionOutcome} is null or ${oneOf(table.decisionOutcome, DECISION_OUTCOMES)}`,
    ),
    // Decided and undecided are one fact in three columns. The parentheses are load-bearing: `IN`
    // binds looser than `=` in PostgreSQL, so without them the comparison would parse the wrong
    // way round. `archived` sits outside the list, which is what makes an expired application
    // legal with no instant and no outcome.
    check(
      "tenant_applications_decided_at_matches_state",
      sql`(${oneOf(table.state, DECIDED_STATES)}) = (${table.decidedAt} is not null)
        and (${oneOf(table.state, DECIDED_STATES)}) = (${table.decisionOutcome} is not null)`,
    ),
    // A workspace exists for an approval and for nothing else, in both directions: a provisioned
    // row names one, a row in any other state names none, and a refusal cannot have provisioned.
    check(
      "tenant_applications_provisioned_matches_outcome",
      sql`(${table.state} <> 'provisioned' or ${oneOf(table.decisionOutcome, APPROVALS)})
        and (${table.provisionedWorkspaceId} is not null) = (${table.state} = 'provisioned')`,
    ),
    // An application that expired before it was submitted could never be decided and would mean
    // the writer's clock or lifetime is wrong, which is worth refusing rather than storing.
    check(
      "tenant_applications_expires_after_created",
      sql`${table.expiresAt} > ${table.createdAt}`,
    ),
    msPrecision("tenant_applications_created_at_ms", table.createdAt),
    msPrecision("tenant_applications_decided_at_ms", table.decidedAt),
    msPrecision("tenant_applications_expires_at_ms", table.expiresAt),
  ],
);

export type TenantApplicationRow = typeof tenantApplications.$inferSelect;
export type NewTenantApplicationRow = typeof tenantApplications.$inferInsert;
