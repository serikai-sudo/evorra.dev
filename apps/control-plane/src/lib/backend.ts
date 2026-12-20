import { currentWorkspace, workspaceState } from "./workspace-context";
import {
  ACCOUNT_EVENT_KINDS,
  readLatestSignedCheckpoint,
  verifyAuditChain,
  type VerifyReport,
} from "@mcpshield/audit";
import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  operatorMemberships,
  operatorInvites,
  policyVersions,
  roleChangeProposals,
  slugSchema,
  tenantApplications,
  tenantApplicationSignals,
  type Database,
  type DatabaseHandle,
} from "@mcpshield/db";
import { and, asc, desc, eq, ilike, inArray, or, sql, type SQL } from "drizzle-orm";

import { readDatabaseConfig, type OptionalConfig } from "@/env";

import { readActivity, type ActivityRead, type EventRow } from "./activity";
import type {
  AdmissionFilter,
  AdmissionRow,
  AdmissionSummaryRow,
  SignalRow,
} from "./admissions-view";
import { AGENT_TABLE_NAMES, type AgentTableCounts } from "./agents-view";
import { readDecisions as groupDecisions, type AuditRow, type DecisionsRead } from "./decisions";
import { getEvidenceKeys } from "./evidence-keys";
import { VOCABULARY, type AuditHead, type Vocabulary } from "./fixtures";
import { formatCount } from "./format";
import { readOperators, type OperatorAccountRow, type OperatorsRead } from "./operators";
import {
  accountActivity,
  roleChangeProposals as shapeProposals,
  teamInvites,
  type AccountActivityRead,
  type AccountEventRow,
  type InvitesRead,
  type PendingInviteRow,
  type ProposalRow,
  type ProposalsRead,
} from "./team-view";
import {
  toPolicyDetail,
  toPolicySummary,
  type PolicyDetail,
  type PolicySummary,
  type PolicyVersionDetailRow,
  type PolicyVersionRow,
} from "./policies";

/**
 * Data loaders for Server Components. Every result says where it came from:
 * - `fixture`: the backend for it is not configured (explicit demo mode) or not built yet;
 * - `live`: read from the configured backend;
 * - `unavailable`: the backend IS configured but failed or timed out. Never a fixture fallback:
 *   demo data must not pass for live data.
 */
export type FromFixture<T> = { readonly source: "fixture"; readonly data: T };

/**
 * Why a backend that exists gave no data. Required on every `unavailable`, so no loader can leave
 * a screen guessing: `not_configured` — the deployment has no such backend set up; `misconfigured`
 * — it is set up and does not parse; `did_not_answer` — it is set up and the read failed or timed
 * out. No value of the configuration ever travels with it.
 *
 * The last two name the language model rather than the database, because the sandbox compiles a
 * rule the way the other screens read a table, and "no model is connected" is a different sentence
 * from "no database is set up". Every reason has exactly one sentence in `UNAVAILABLE_REASON`.
 */
export type UnavailableReason =
  | "not_configured"
  | "misconfigured"
  | "did_not_answer"
  | "model_not_configured"
  | "model_misconfigured";

export type Unavailable = { readonly source: "unavailable"; readonly reason: UnavailableReason };

export type Sourced<T> =
  FromFixture<T> | { readonly source: "live"; readonly data: T } | Unavailable;

/** The backend is configured but a read of it failed or timed out. */
const DID_NOT_ANSWER: Unavailable = { source: "unavailable", reason: "did_not_answer" };

/** The backend is not usable before any read: not set up, or set up wrongly. */
function unavailableFor(config: { readonly kind: "absent" | "invalid" }): Unavailable {
  return {
    source: "unavailable",
    reason: config.kind === "absent" ? "not_configured" : "misconfigured",
  };
}

/** Live head of the audit chain, or `null` when the chain is empty. */
export type LiveAuditHead = AuditHead | null;

export type AuditVerification =
  /** No audit database configured: there is nothing real to verify. */
  | { readonly status: "demo" }
  | { readonly status: "unavailable" }
  /** The chain has no entries: nothing was verified, so nothing is claimed. */
  | { readonly status: "empty" }
  | { readonly status: "verified"; readonly entries: string }
  /** `entry`: the first entry that does not check out, when the report names one. */
  | { readonly status: "tampered"; readonly entry?: string };

/** State of the "Verify the log now" form: `idle` until the first check. */
export type AuditVerifyState = { readonly status: "idle" } | AuditVerification;

const HEAD_STATEMENT_TIMEOUT_MS = 2_000;
const HEAD_DEADLINE_MS = 2_500;
const POLICIES_STATEMENT_TIMEOUT_MS = 2_000;
const POLICIES_DEADLINE_MS = 2_500;
/**
 * The newest versions a list shows; the register grows without bound.
 *
 * Exported because a screen that offers an action on these rows has to be able to say when it is
 * showing a window rather than everything: a pending version older than this window could not be
 * approved from a list that never mentions it.
 */
export const POLICIES_LIMIT = 100;
/** A bank's security team, with room to spare. The table is append-only apart from `active`. */
const OPERATORS_LIMIT = 200;
const DECISIONS_STATEMENT_TIMEOUT_MS = 2_000;
const DECISIONS_DEADLINE_MS = 2_500;
/**
 * The decisions one screen shows. Bounded because the chain grows without bound and because the
 * read is index-served only while it stays "the newest N by sequence".
 */
export const DECISIONS_LIMIT = 50;
/** Rows the activity table shows per page; it pages back by sequence number. */
const ACTIVITY_LIMIT = 100;
/** The invitations one screen lists. Bounded like the rest, though the table stays small. */
const INVITES_LIMIT = 100;
/** Account entries per page of the team tail; it pages back by sequence number. */
const ACCOUNT_EVENTS_LIMIT = 25;

/**
 * How many pending role-change proposals the screen reads. The partial unique index admits one per
 * subject, so this is a ceiling on living admins-in-waiting, not on history.
 */
const PROPOSALS_LIMIT = 100;
/** The applications one queue shows; the register grows without bound. */
export const ADMISSIONS_LIMIT = 100;
/** Readings about one application: two kinds, re-collected at most every thirty days. */
const ADMISSION_SIGNALS_LIMIT = 100;
const VERIFY_TIMEOUT_MS = 30_000;
const VERIFY_DEADLINE_MS = 35_000;

/** Route parameter → id, or `undefined` (the page answers 404). */
export function parseId(value: unknown): string | undefined {
  const parsed = slugSchema.safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

function fingerprint(hash: Uint8Array): string {
  const hex = Buffer.from(hash).toString("hex");
  return `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

/** Rejects after `ms`; the late result of `work` is ignored. */
function withDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error("deadline"));
    }, ms);
  });
  return Promise.race([work, deadline]).finally(() => {
    clearTimeout(timer);
  });
}

/** The two audit reads the control plane needs; the Postgres one is `postgresAuditStore`. */
export type AuditStore = {
  /** Latest entry of the chain as stored (not verified), or `null` for an empty chain. */
  readonly head: () => Promise<LiveAuditHead>;
  /** Full verification of the chain, not trusting the database. */
  readonly verify: () => Promise<VerifyReport>;
};

async function readHead(db: Database): Promise<LiveAuditHead> {
  const rows = await db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(HEAD_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({ sequenceNumber: auditEvents.sequenceNumber, hash: auditEvents.hash })
        .from(auditEvents)
        .orderBy(desc(auditEvents.sequenceNumber))
        .limit(1);
    },
    { accessMode: "read only" },
  );
  const head = rows[0];
  return head === undefined
    ? null
    : { entries: head.sequenceNumber, fingerprint: fingerprint(head.hash) };
}

/**
 * The newest versions of the signed policy register.
 *
 * Read only and bounded, like every read this file makes from a page: a screen must not be able
 * to hold a write lock or to run without a deadline. Ordered by version number, which the writer
 * assigns as "last plus one", so the newest change is first.
 */
async function readPolicyVersions(db: Database): Promise<readonly PolicyVersionRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          versionNumber: policyVersions.versionNumber,
          requirementText: policyVersions.requirementText,
          irHash: policyVersions.irHash,
          bundleDigest: policyVersions.bundleDigest,
          authorSub: policyVersions.authorSub,
          approverSub: policyVersions.approverSub,
          approvedAt: policyVersions.approvedAt,
          createdAt: policyVersions.createdAt,
        })
        .from(policyVersions)
        .orderBy(desc(policyVersions.versionNumber))
        .limit(POLICIES_LIMIT);
    },
    { accessMode: "read only" },
  );
}

/**
 * One version of the register, in full.
 *
 * A separate query rather than a filter over the list: the list is capped at the newest hundred
 * versions, so an older version would be missing from it while being perfectly real, and the
 * detail screen would answer 404 for a row that exists.
 */
async function readPolicyVersion(
  db: Database,
  versionNumber: number,
): Promise<PolicyVersionDetailRow | undefined> {
  const rows = await db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          versionNumber: policyVersions.versionNumber,
          requirementText: policyVersions.requirementText,
          irHash: policyVersions.irHash,
          bundleDigest: policyVersions.bundleDigest,
          authorSub: policyVersions.authorSub,
          approverSub: policyVersions.approverSub,
          approvedAt: policyVersions.approvedAt,
          createdAt: policyVersions.createdAt,
          signatureKeyId: policyVersions.signatureKeyId,
          signatureValue: policyVersions.signatureValue,
        })
        .from(policyVersions)
        .where(eq(policyVersions.versionNumber, BigInt(versionNumber)))
        .limit(1);
    },
    { accessMode: "read only" },
  );
  return rows[0];
}

/**
 * The newest requests the audit chain records.
 *
 * Two reads and no join in SQL. The first takes the newest rows that open or end a request:
 * `authorize`, and `upstream_error` as well, because a call that failed at identity, at the PDP
 * or on the quota has no `authorize` row at all. Reading for `authorize` alone would hide exactly
 * the traffic worth seeing — a flood of forged tokens would leave the screen reporting no calls.
 *
 * The second takes **every** row of those request ids, `authorize` included, so a request whose
 * `authorize` fell outside the first window is still read as decided rather than as refused before
 * a decision. `audit_events_request_id_idx` covers it, and the ids are at most `limit` of them.
 *
 * Grouping happens in TypeScript (`./decisions`): the alternative is a self-join with a jsonb
 * extraction, and nothing in this table is indexed by anything inside the payload.
 *
 * Operator events are excluded in SQL by `event_type`, so a policy approval can never be read as
 * an agent's call.
 *
 * On cost: the first read is bounded and walks the primary key backwards with a filter, so it is
 * fast while agent rows are dense and degrades to a scan on a chain that is mostly something else.
 * The 2 s statement timeout is what bounds that case, and the screen then reads unavailable.
 */
async function readDecisions(db: Database, limit: number): Promise<readonly AuditRow[]> {
  const columns = {
    sequenceNumber: auditEvents.sequenceNumber,
    requestId: auditEvents.requestId,
    eventType: auditEvents.eventType,
    toolName: auditEvents.toolName,
    occurredAt: auditEvents.occurredAt,
    // Read as text and parsed once here. Drizzle would hand back a jsonb value it parsed itself,
    // and the chain's own verifier reads this column as text for the same reason.
    payload: sql<string>`${auditEvents.payload}::text`,
  };
  return db
    .transaction(
      async (tx) => {
        // A constant, not input: SET takes no bind parameters.
        await tx.execute(
          sql.raw(`SET LOCAL statement_timeout = ${String(DECISIONS_STATEMENT_TIMEOUT_MS)}`),
        );
        const openers = await tx
          .select({ requestId: auditEvents.requestId })
          .from(auditEvents)
          .where(inArray(auditEvents.eventType, ["authorize", "upstream_error"]))
          .orderBy(desc(auditEvents.sequenceNumber))
          .limit(limit);
        if (openers.length === 0) {
          return [];
        }
        const ids = [...new Set(openers.map((row) => row.requestId))];
        return tx
          .select(columns)
          .from(auditEvents)
          .where(
            and(
              inArray(auditEvents.requestId, ids),
              inArray(auditEvents.eventType, [
                "authorize",
                "upstream_ok",
                "upstream_error",
                "deny_response",
              ]),
            ),
          );
      },
      { accessMode: "read only" },
    )
    .then((rows) =>
      rows.map((row) => ({
        sequenceNumber: row.sequenceNumber,
        requestId: row.requestId,
        eventType: row.eventType,
        toolName: row.toolName,
        occurredAt: row.occurredAt,
        payload: parsePayload(row.payload),
      })),
    );
}

/**
 * Every operator of this deployment, oldest first.
 *
 * Oldest first on purpose: the register is append-only apart from one flag, so the order rows were
 * created in is the order the team grew, and reading it the other way would put whoever joined
 * last at the top of a list whose subject is who has had access the longest.
 *
 * The password record and the sealed TOTP seed are not selected. They have exactly two readers in
 * this repository, both inside the login path, and a list of people is not one of them.
 */
async function readOperatorAccounts(db: Database): Promise<readonly OperatorAccountRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          sub: operatorAccounts.sub,
          email: operatorAccounts.email,
          roles: operatorMemberships.roles,
          provider: operatorAccounts.provider,
          active: sql<boolean>`${operatorMemberships.active} AND ${operatorAccounts.active}`,
          createdAt: operatorMemberships.createdAt,
        })
        .from(operatorMemberships)
        .innerJoin(operatorAccounts, eq(operatorAccounts.sub, operatorMemberships.sub))
        .orderBy(operatorMemberships.createdAt)
        .limit(OPERATORS_LIMIT);
    },
    { accessMode: "read only" },
  );
}

/** The newest rows of the chain, flat and newest first; the table under the activity screen. */
async function readEvents(
  db: Database,
  limit: number,
  before: number | undefined,
): Promise<readonly EventRow[]> {
  const rows = await db.transaction(
    async (tx) => {
      // Constants, not input: SET takes no bind parameters and `before` is bound below.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(DECISIONS_STATEMENT_TIMEOUT_MS)}`),
      );
      const base = tx
        .select({
          sequenceNumber: auditEvents.sequenceNumber,
          requestId: auditEvents.requestId,
          eventType: auditEvents.eventType,
          toolName: auditEvents.toolName,
          recordedAt: auditEvents.recordedAt,
          payload: sql<string>`${auditEvents.payload}::text`,
        })
        .from(auditEvents);
      const filtered =
        before === undefined
          ? base
          : base.where(sql`${auditEvents.sequenceNumber} < ${BigInt(before)}`);
      return filtered.orderBy(desc(auditEvents.sequenceNumber)).limit(limit);
    },
    { accessMode: "read only" },
  );
  return rows.map((row) => ({
    sequenceNumber: row.sequenceNumber,
    requestId: row.requestId,
    eventType: row.eventType,
    toolName: row.toolName,
    recordedAt: row.recordedAt,
    payload: parsePayload(row.payload),
  }));
}

/**
 * The invitations nobody has used, oldest first.
 *
 * Only `pending` rows: a claimed one is an account, and the members table is where accounts
 * belong. The token hash is not selected — the register holds it so that reading the table is not
 * the same as being able to use the links in it, and a list of invitations is not a reader of it.
 */
async function readPendingInvites(db: Database): Promise<readonly PendingInviteRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return (
        tx
          .select({
            id: operatorInvites.id,
            sub: operatorInvites.sub,
            roles: operatorInvites.roles,
            invitedBy: operatorInvites.invitedBy,
            createdAt: operatorInvites.createdAt,
            expiresAt: operatorInvites.expiresAt,
          })
          .from(operatorInvites)
          .where(eq(operatorInvites.state, "pending"))
          // Oldest first: the one closest to lapsing is the one an admin has to chase or withdraw.
          // `id` breaks the tie, because `created_at` is truncated to the millisecond and two
          // invitations can share one.
          .orderBy(operatorInvites.createdAt, operatorInvites.id)
          .limit(INVITES_LIMIT)
      );
    },
    { accessMode: "read only" },
  );
}

/** Readings not superseded, fresh or not: whether the orchestrator has run on an application. */
// Qualified by hand: inside a single-table select drizzle renders a column without its table, and
// `s.application_id = "id"` would then compare against the signal's own id and count nothing.
const liveSignalCount = sql<number>`(select count(*)::int from tenant_application_signals s
  where s.application_id = "tenant_applications"."id" and s.superseded_at is null)`;

/** `%` and `_` are pattern characters to ILIKE; the search box means them literally. */
function containsPattern(text: string): string {
  return `%${text.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
}

function admissionFilter(filter: AdmissionFilter): SQL | undefined {
  switch (filter) {
    case "deferred":
      return and(eq(tenantApplications.state, "collecting"), sql`${liveSignalCount} > 0`);
    case "collecting":
      return and(
        inArray(tenantApplications.state, ["submitted", "collecting"]),
        sql`${liveSignalCount} = 0`,
      );
    case "approved":
      return inArray(tenantApplications.decisionOutcome, ["auto_approve", "manual_approve"]);
    case "all":
      return undefined;
  }
}

/**
 * The queue: open applications first — they are the ones somebody has to act on — then newest.
 * `id` breaks the tie, because `created_at` is truncated to the millisecond.
 */
async function readAdmissions(
  db: Database,
  filter: AdmissionFilter,
  search: string | undefined,
): Promise<readonly AdmissionSummaryRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      const pattern = search === undefined ? undefined : containsPattern(search);
      return tx
        .select({
          id: tenantApplications.id,
          applicantSub: tenantApplications.applicantSub,
          orgLegalName: tenantApplications.orgLegalName,
          orgIdentifierType: tenantApplications.orgIdentifierType,
          orgIdentifierValue: tenantApplications.orgIdentifierValue,
          state: tenantApplications.state,
          decisionOutcome: tenantApplications.decisionOutcome,
          createdAt: tenantApplications.createdAt,
          liveSignals: liveSignalCount,
        })
        .from(tenantApplications)
        .where(
          and(
            admissionFilter(filter),
            pattern === undefined
              ? undefined
              : or(
                  ilike(tenantApplications.applicantSub, pattern),
                  ilike(tenantApplications.orgLegalName, pattern),
                  ilike(tenantApplications.orgIdentifierValue, pattern),
                  ilike(tenantApplications.requestedWorkspaceSlug, pattern),
                ),
          ),
        )
        .orderBy(
          sql`case when ${tenantApplications.state} in ('submitted', 'collecting') then 0 else 1 end`,
          desc(tenantApplications.createdAt),
          asc(tenantApplications.id),
        )
        .limit(ADMISSIONS_LIMIT);
    },
    { accessMode: "read only" },
  );
}

async function readAdmission(
  db: Database,
  applicationId: string,
): Promise<AdmissionRow | undefined> {
  return db.transaction(
    async (tx) => {
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      const rows = await tx
        .select({
          id: tenantApplications.id,
          applicantSub: tenantApplications.applicantSub,
          orgLegalName: tenantApplications.orgLegalName,
          orgCountry: tenantApplications.orgCountry,
          orgIdentifierType: tenantApplications.orgIdentifierType,
          orgIdentifierValue: tenantApplications.orgIdentifierValue,
          requestedWorkspaceSlug: tenantApplications.requestedWorkspaceSlug,
          state: tenantApplications.state,
          decisionOutcome: tenantApplications.decisionOutcome,
          decidedAt: tenantApplications.decidedAt,
          provisionedWorkspaceId: tenantApplications.provisionedWorkspaceId,
          createdAt: tenantApplications.createdAt,
          expiresAt: tenantApplications.expiresAt,
        })
        .from(tenantApplications)
        .where(eq(tenantApplications.id, applicationId))
        .limit(1);
      return rows[0];
    },
    { accessMode: "read only" },
  );
}

async function readAdmissionSignals(
  db: Database,
  applicationId: string,
): Promise<readonly SignalRow[]> {
  return db.transaction(
    async (tx) => {
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx
        .select({
          id: tenantApplicationSignals.id,
          signalKind: tenantApplicationSignals.signalKind,
          outcome: tenantApplicationSignals.outcome,
          payload: tenantApplicationSignals.payload,
          source: tenantApplicationSignals.source,
          collectedAt: tenantApplicationSignals.collectedAt,
          expiresAt: tenantApplicationSignals.expiresAt,
          supersededAt: tenantApplicationSignals.supersededAt,
        })
        .from(tenantApplicationSignals)
        .where(eq(tenantApplicationSignals.applicationId, applicationId))
        .orderBy(desc(tenantApplicationSignals.collectedAt), asc(tenantApplicationSignals.id))
        .limit(ADMISSION_SIGNALS_LIMIT);
    },
    { accessMode: "read only" },
  );
}

/**
 * The role changes waiting for a second admin, oldest first.
 *
 * Only `pending` rows: a decided proposal is history, and the thing an admin can act on is the one
 * still waiting. Both role sets are selected, because the list has to show what would change, and
 * `proposer_sub` because the viewer may not approve their own.
 */
async function readPendingRoleChanges(db: Database): Promise<readonly ProposalRow[]> {
  return db.transaction(
    async (tx) => {
      // A constant, not input: SET takes no bind parameters.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return (
        tx
          .select({
            id: roleChangeProposals.id,
            proposerSub: roleChangeProposals.proposerSub,
            subjectSub: roleChangeProposals.subjectSub,
            fromRoles: roleChangeProposals.fromRoles,
            toRoles: roleChangeProposals.toRoles,
            createdAt: roleChangeProposals.createdAt,
          })
          .from(roleChangeProposals)
          .where(eq(roleChangeProposals.state, "pending"))
          // Oldest first: the one that has waited longest is the one to decide. `id` breaks the
          // tie, because `created_at` is truncated to the millisecond.
          .orderBy(roleChangeProposals.createdAt, roleChangeProposals.id)
          .limit(PROPOSALS_LIMIT)
      );
    },
    { accessMode: "read only" },
  );
}

/**
 * The account half of the chain, newest first: the four entries that say who can sign in.
 *
 * Filtered by `event_type`, which `audit_events_event_type_idx` serves, and never by `tool_name`
 * — it is NULL for every operator entry, not only these four. The payload is read as text and
 * parsed here for the reason the chain's own verifier does the same: drizzle's jsonb parser would
 * re-read a column that had been replaced by a string of JSON and find an object either way.
 */
async function readAccountEvents(
  db: Database,
  limit: number,
  before: number | undefined,
): Promise<readonly AccountEventRow[]> {
  const rows = await db.transaction(
    async (tx) => {
      // Constants, not input: SET takes no bind parameters and `before` is bound below.
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(DECISIONS_STATEMENT_TIMEOUT_MS)}`),
      );
      const kinds = tx
        .select({
          sequenceNumber: auditEvents.sequenceNumber,
          eventType: auditEvents.eventType,
          recordedAt: auditEvents.recordedAt,
          payload: sql<string>`${auditEvents.payload}::text`,
        })
        .from(auditEvents);
      const scoped =
        before === undefined
          ? kinds.where(inArray(auditEvents.eventType, ACCOUNT_EVENT_KINDS))
          : kinds.where(
              and(
                inArray(auditEvents.eventType, ACCOUNT_EVENT_KINDS),
                sql`${auditEvents.sequenceNumber} < ${BigInt(before)}`,
              ),
            );
      return scoped.orderBy(desc(auditEvents.sequenceNumber)).limit(limit);
    },
    { accessMode: "read only" },
  );
  return rows.map((row) => ({
    sequenceNumber: row.sequenceNumber,
    eventType: row.eventType,
    recordedAt: row.recordedAt,
    payload: parsePayload(row.payload),
  }));
}

/**
 * A row count for each of the eight agent tables, in one read.
 *
 * Counts, not rows: the screen says how much is in each table, and no runtime fills them yet, so a
 * list of agents would be an empty list. One statement rather than eight round trips, and the
 * table names are a fixed allow-list, never input.
 */
async function readAgentTableCounts(db: Database): Promise<AgentTableCounts> {
  const selects = AGENT_TABLE_NAMES.map((name) =>
    sql.raw(`(SELECT count(*) FROM ${name}) AS ${name}`),
  );
  const rows = await db.transaction(
    async (tx) => {
      await tx.execute(
        sql.raw(`SET LOCAL statement_timeout = ${String(POLICIES_STATEMENT_TIMEOUT_MS)}`),
      );
      return tx.execute(sql`SELECT ${sql.join(selects, sql.raw(", "))}`);
    },
    { accessMode: "read only" },
  );
  const row: unknown = rows.rows[0];
  const counts = Object.fromEntries(AGENT_TABLE_NAMES.map((name) => [name, countOf(row, name)]));
  return counts as AgentTableCounts;
}

/** A count read back from Postgres: `count(*)` is a `bigint` the driver returns as a string. */
function countOf(row: unknown, key: string): number {
  if (typeof row !== "object" || row === null) {
    return 0;
  }
  const value: unknown = Object.getOwnPropertyDescriptor(row, key)?.value;
  const parsed = typeof value === "string" ? Number(value) : typeof value === "number" ? value : 0;
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
}

/** The newest signed checkpoint of the chain, for the metric tile; `null` when there is none. */
export type CheckpointHead = {
  readonly sequenceNumber: number;
  readonly recordedAt: string;
} | null;

async function readCheckpointHead(db: Database): Promise<CheckpointHead> {
  const keys = getEvidenceKeys();
  if (!keys.ok) {
    return null;
  }
  const checkpoint = await readLatestSignedCheckpoint(db, { verifier: keys.verifier });
  return checkpoint === undefined
    ? null
    : {
        sequenceNumber: checkpoint.checkpoint.sequenceNumber,
        recordedAt: checkpoint.checkpoint.recordedAt,
      };
}

/** A payload this screen cannot read is a row it leaves out, never a page that fails. */
function parsePayload(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * One pool per URL for the whole process. The audit card reads through it, and so does the live
 * MCP server's audit sink and checkpoint writer (`./mcp-server`): a second pool would double the
 * connections to the same database and, worse, serialise the hash chain against itself across two
 * sets of connections for no reason.
 */
const pools = new Map<string, DatabaseHandle>();

export function sharedDatabase(databaseUrl: string, workspaceId?: string): Database {
  let handle = pools.get(databaseUrl);
  if (!handle) {
    handle = createDatabase(databaseUrl);
    pools.set(databaseUrl, handle);
  }
  return workspaceId === undefined ? handle.identity : handle.forWorkspace(workspaceId);
}

/**
 * The admissions handle (0014): every transaction runs as `evorra_admission`, the one role that
 * reaches the tenant application register. Same pool as `sharedDatabase`.
 */
export function admissionDatabase(databaseUrl: string): Database {
  let handle = pools.get(databaseUrl);
  if (!handle) {
    handle = createDatabase(databaseUrl);
    pools.set(databaseUrl, handle);
  }
  return handle.admission;
}

/**
 * The public intake handle (0016): every transaction runs as `evorra_intake`, which can insert an
 * undecided application and do nothing else. Same pool as `sharedDatabase`.
 */
export function intakeDatabase(databaseUrl: string): Database {
  let handle = pools.get(databaseUrl);
  if (!handle) {
    handle = createDatabase(databaseUrl);
    pools.set(databaseUrl, handle);
  }
  return handle.intake;
}

/**
 * The public status handle (0018): every transaction runs as `evorra_status`, which reads the eight
 * columns a status page shows and can write nothing. Same pool as `sharedDatabase`.
 */
export function statusDatabase(databaseUrl: string): Database {
  let handle = pools.get(databaseUrl);
  if (!handle) {
    handle = createDatabase(databaseUrl);
    pools.set(databaseUrl, handle);
  }
  return handle.status;
}

/**
 * The `evorra_founder` handle on the same pool: no table at all, only the two functions that answer
 * whether a provisioned workspace still has an open seat and fill it once (0020).
 */
export function founderDatabase(databaseUrl: string): Database {
  let handle = pools.get(databaseUrl);
  if (!handle) {
    handle = createDatabase(databaseUrl);
    pools.set(databaseUrl, handle);
  }
  return handle.founder;
}

/** Audit reads over a pooled connection to `DATABASE_URL`; the pool lives for the process. */
export function postgresAuditStore(databaseUrl: string): AuditStore {
  const db = sharedDatabase(databaseUrl, currentWorkspace());
  return {
    head: () => readHead(db),
    verify: () => verifyAuditChain({ db, timeoutMs: VERIFY_TIMEOUT_MS }),
  };
}

export type BackendDeps = {
  readonly database: OptionalConfig<string>;
  readonly openAuditStore?: (databaseUrl: string) => AuditStore;
  readonly readPolicies?: (databaseUrl: string) => Promise<readonly PolicyVersionRow[]>;
  readonly readPolicy?: (
    databaseUrl: string,
    versionNumber: number,
  ) => Promise<PolicyVersionDetailRow | undefined>;
  readonly readDecisions?: (databaseUrl: string, limit: number) => Promise<readonly AuditRow[]>;
  readonly readOperators?: (databaseUrl: string) => Promise<readonly OperatorAccountRow[]>;
  readonly readPendingInvites?: (databaseUrl: string) => Promise<readonly PendingInviteRow[]>;
  readonly readPendingRoleChanges?: (databaseUrl: string) => Promise<readonly ProposalRow[]>;
  readonly readAccountEvents?: (
    databaseUrl: string,
    limit: number,
    before: number | undefined,
  ) => Promise<readonly AccountEventRow[]>;
  readonly readAdmissions?: (
    databaseUrl: string,
    filter: AdmissionFilter,
    search: string | undefined,
  ) => Promise<readonly AdmissionSummaryRow[]>;
  readonly readAdmission?: (
    databaseUrl: string,
    applicationId: string,
  ) => Promise<AdmissionRow | undefined>;
  readonly readAdmissionSignals?: (
    databaseUrl: string,
    applicationId: string,
  ) => Promise<readonly SignalRow[]>;
  /**
   * Epoch milliseconds, for the one read whose shape depends on the time: whether an invitation
   * has lapsed is a comparison, and a comparison a test cannot fix is a test that passes for a day.
   */
  readonly now?: () => number;
};

/** Which policy the live server is enforcing, when the composition is already running. */
export type DeployedPolicy = { readonly irHash: string; readonly serverLabel: string };

/**
 * One loader is still `FromFixture`, and only one: the vocabulary is built into the application
 * because no registry of tools exists to read it from, and the screen that shows it says so. Every
 * other loader here reads a backend that exists, which is why none of them falls back to a sample.
 */
export type Backend = {
  /**
   * The signed policy register. `deployed` is passed in rather than read here: the only way to
   * know which policy is live is to ask the composition, and this module must not import it, both
   * because that would be a cycle through `sharedDatabase` and because reading a list must never
   * be the thing that starts a worker.
   */
  policies(deployed?: DeployedPolicy): Promise<Sourced<readonly PolicySummary[]>>;
  /**
   * One version. `live` with `undefined` data means the register answered and has no such
   * version, which the page turns into a 404; `unavailable` means it did not answer, which is a
   * different thing and must not read as "no such policy".
   */
  policy(
    versionNumber: number,
    deployed?: DeployedPolicy,
  ): Promise<Sourced<PolicyDetail | undefined>>;
  vocabulary(): FromFixture<Vocabulary>;
  /**
   * The newest decisions of the audit chain, newest first. No fixture: the chain is a backend that
   * exists, so a database that is not configured gives `unavailable` and not sample calls.
   */
  decisions(limit?: number): Promise<Sourced<DecisionsRead>>;
  auditHead(): Promise<Sourced<LiveAuditHead>>;
  verifyAudit(): Promise<AuditVerification>;
  /**
   * Who may change a policy on this deployment. No fixture: a list of people with access to a
   * bank's policy register is the last place a sample belongs.
   */
  operators(): Promise<Sourced<OperatorsRead>>;
  /** The newest rows of the chain, newest first; the table on the activity screen. */
  events(before?: number): Promise<Sourced<ActivityRead>>;
  /**
   * The invitations nobody has used. No fixture, for the reason `operators` gives: a sample
   * invitation is a sample way into a bank's console.
   */
  pendingInvites(): Promise<Sourced<InvitesRead>>;
  /**
   * The role changes waiting for a second admin. No fixture, for the reason `operators` gives: a
   * sample proposal would be an invitation to press Approve on nothing.
   */
  pendingRoleChanges(viewer: string): Promise<Sourced<ProposalsRead>>;
  /** The account half of the chain, newest first; the tail on the team screen. */
  accountEvents(before?: number): Promise<Sourced<AccountActivityRead>>;
  /** The newest signed checkpoint, for the chain-state metric tile. */
  checkpointHead(): Promise<Sourced<CheckpointHead>>;
  /** A row count for each of the eight agent tables; `unavailable`, never zeros, with no database. */
  agentTables(): Promise<Sourced<AgentTableCounts>>;
  /**
   * The tenant application register, open ones first, then newest. No fixture: a sample company
   * waiting for admission would be a sample button to press. Read as `evorra_admission`; the
   * screen that calls this is the one that decides who may.
   */
  admissions(
    filter: AdmissionFilter,
    search?: string,
  ): Promise<Sourced<readonly AdmissionSummaryRow[]>>;
  /** One application; `live` with `undefined` is "no such application". */
  admission(applicationId: string): Promise<Sourced<AdmissionRow | undefined>>;
  /** Every reading recorded about one application, newest first, superseded ones included. */
  admissionSignals(applicationId: string): Promise<Sourced<readonly SignalRow[]>>;
};

export function createBackend(deps: BackendDeps): Backend {
  let store: AuditStore | undefined;
  /** At most one full-chain verification at a time: concurrent requests share its result. */
  let verifying: Promise<AuditVerification> | undefined;
  /** Opened lazily, once; only reached when the configuration is `present`. */
  const auditStore = (databaseUrl: string): AuditStore => {
    store ??= (deps.openAuditStore ?? postgresAuditStore)(databaseUrl);
    return store;
  };

  const verify = async (): Promise<AuditVerification> => {
    switch (deps.database.kind) {
      case "absent":
        return { status: "demo" };
      case "invalid":
        return { status: "unavailable" };
      case "present":
        try {
          const report = await withDeadline(
            auditStore(deps.database.value).verify(),
            VERIFY_DEADLINE_MS,
          );
          if (!report.valid) {
            const at = report.firstBreakAt?.sequenceNumber;
            return at === undefined
              ? { status: "tampered" }
              : { status: "tampered", entry: formatCount(at) };
          }
          return report.head === undefined
            ? { status: "empty" }
            : { status: "verified", entries: formatCount(report.head.sequenceNumber) };
        } catch {
          return { status: "unavailable" };
        }
    }
  };

  return {
    policies: async (deployed) => {
      // No fixture branch at all. The register exists, so an answer that is not from it would be
      // invented data on a screen whose whole subject is what the bank actually approved.
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readPolicies ??
          ((url: string) => readPolicyVersions(sharedDatabase(url, currentWorkspace())));
        const rows = await withDeadline(read(deps.database.value), POLICIES_DEADLINE_MS);
        return { source: "live", data: rows.map((row) => toPolicySummary(row, deployed)) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    policy: async (versionNumber, deployed) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readPolicy ??
          ((url: string, version: number) =>
            readPolicyVersion(sharedDatabase(url, currentWorkspace()), version));
        const row = await withDeadline(
          read(deps.database.value, versionNumber),
          POLICIES_DEADLINE_MS,
        );
        return {
          source: "live",
          data: row === undefined ? undefined : toPolicyDetail(row, deployed),
        };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    vocabulary: () => ({ source: "fixture", data: VOCABULARY }),
    decisions: async (limit = DECISIONS_LIMIT) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      const bounded = Number.isSafeInteger(limit)
        ? Math.min(Math.max(limit, 1), DECISIONS_LIMIT)
        : DECISIONS_LIMIT;
      try {
        const read =
          deps.readDecisions ??
          ((url: string, rows: number) =>
            readDecisions(sharedDatabase(url, currentWorkspace()), rows));
        const rows = await withDeadline(read(deps.database.value, bounded), DECISIONS_DEADLINE_MS);
        return { source: "live", data: groupDecisions(rows) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    auditHead: async () => {
      switch (deps.database.kind) {
        // No fixture here either, since phase 5. The chain exists, and a fingerprint nobody
        // computed, shown where an operator checks whether the log was tampered with, is the
        // worst possible place for demo data.
        case "absent":
        case "invalid":
          return unavailableFor(deps.database);
        case "present":
          try {
            const head = auditStore(deps.database.value).head();
            return { source: "live", data: await withDeadline(head, HEAD_DEADLINE_MS) };
          } catch {
            return DID_NOT_ANSWER;
          }
      }
    },
    verifyAudit: () => {
      verifying ??= verify().finally(() => {
        verifying = undefined;
      });
      return verifying;
    },
    operators: async () => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readOperators ??
          ((url: string) => readOperatorAccounts(sharedDatabase(url, currentWorkspace())));
        const rows = await withDeadline(read(deps.database.value), POLICIES_DEADLINE_MS);
        return { source: "live", data: readOperators(rows) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    events: async (before) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      // The query-string value is attacker-controlled, so a before that is not a sane sequence
      // number is read as "the newest page" rather than trusted into the query.
      const bounded =
        typeof before === "number" && Number.isSafeInteger(before) && before > 1
          ? before
          : undefined;
      try {
        const rows = await withDeadline(
          readEvents(
            sharedDatabase(deps.database.value, currentWorkspace()),
            ACTIVITY_LIMIT,
            bounded,
          ),
          DECISIONS_DEADLINE_MS,
        );
        return { source: "live", data: readActivity(rows, ACTIVITY_LIMIT) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    pendingInvites: async () => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readPendingInvites ??
          ((url: string) => readPendingInvites(sharedDatabase(url, currentWorkspace())));
        const rows = await withDeadline(read(deps.database.value), POLICIES_DEADLINE_MS);
        return { source: "live", data: teamInvites(rows, (deps.now ?? Date.now)()) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    pendingRoleChanges: async (viewer) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readPendingRoleChanges ??
          ((url: string) => readPendingRoleChanges(sharedDatabase(url, currentWorkspace())));
        const rows = await withDeadline(read(deps.database.value), POLICIES_DEADLINE_MS);
        return { source: "live", data: shapeProposals(rows, viewer) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    accountEvents: async (before) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      // The query-string value is attacker-controlled, so a before that is not a sane sequence
      // number is read as "the newest page" rather than trusted into the query.
      const bounded =
        typeof before === "number" && Number.isSafeInteger(before) && before > 1
          ? before
          : undefined;
      try {
        const read =
          deps.readAccountEvents ??
          ((url: string, limit: number, from: number | undefined) =>
            readAccountEvents(sharedDatabase(url, currentWorkspace()), limit, from));
        const rows = await withDeadline(
          read(deps.database.value, ACCOUNT_EVENTS_LIMIT, bounded),
          DECISIONS_DEADLINE_MS,
        );
        return { source: "live", data: accountActivity(rows, ACCOUNT_EVENTS_LIMIT) };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    checkpointHead: async () => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const head = await withDeadline(
          readCheckpointHead(sharedDatabase(deps.database.value, currentWorkspace())),
          HEAD_DEADLINE_MS,
        );
        return { source: "live", data: head };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    agentTables: async () => {
      // No zeros without a database: zero reads as "we looked and there is nothing", and here we
      // did not look.
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const counts = await withDeadline(
          readAgentTableCounts(sharedDatabase(deps.database.value, currentWorkspace())),
          POLICIES_DEADLINE_MS,
        );
        return { source: "live", data: counts };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    admissions: async (filter, search) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readAdmissions ??
          ((url: string, which: AdmissionFilter, q: string | undefined) =>
            readAdmissions(admissionDatabase(url), which, q));
        const rows = await withDeadline(
          read(deps.database.value, filter, search),
          POLICIES_DEADLINE_MS,
        );
        return { source: "live", data: rows };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    admission: async (applicationId) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readAdmission ??
          ((url: string, id: string) => readAdmission(admissionDatabase(url), id));
        const row = await withDeadline(
          read(deps.database.value, applicationId),
          POLICIES_DEADLINE_MS,
        );
        return { source: "live", data: row };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
    admissionSignals: async (applicationId) => {
      if (deps.database.kind !== "present") {
        return unavailableFor(deps.database);
      }
      try {
        const read =
          deps.readAdmissionSignals ??
          ((url: string, id: string) => readAdmissionSignals(admissionDatabase(url), id));
        const rows = await withDeadline(
          read(deps.database.value, applicationId),
          POLICIES_DEADLINE_MS,
        );
        return { source: "live", data: rows };
      } catch {
        return DID_NOT_ANSWER;
      }
    },
  };
}

export function getBackend(): Backend {
  return workspaceState("backend", () =>
    createBackend({ database: readDatabaseConfig(process.env) }),
  );
}
