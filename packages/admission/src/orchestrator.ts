import {
  tenantApplications,
  tenantApplicationSignals,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import {
  buildAdmissionSchemaV1,
  type AdmissionAuthzRequest,
  type AdmissionOutcome,
  type ApplicationEntity,
  type AuthzDecision,
  type PlatformEntity,
} from "@mcpshield/policy-engine";
import { and, eq, gt, isNull, sql } from "drizzle-orm";
import { z } from "zod";

import { createEmailDomainCollector } from "./email-domain";
import { createKzBvuRegistryCollector } from "./kz-bvu-registry";
import { createOfacSdnCollector } from "./ofac-sdn";
import type {
  AdmissionOrchestrator,
  OrchestrateDeferred,
  OrchestrateInput,
  OrchestrateRefused,
  OrchestrateResult,
  OrchestratorConfig,
  SignalSummary,
} from "./types";

/**
 * The admission orchestrator: one application in, one decision or none out.
 *
 * Everything happens in one serializable transaction, and the order is the reasoning:
 *
 * 1. The input and the clock are checked before the database is touched, so a malformed id never
 *    becomes a query and a broken clock never becomes a `decided_at`.
 * 2. The application is read `FOR UPDATE`. The lock is what makes the decision about the row that
 *    was screened: without it a second run, or an operator, could move the state between the
 *    screening and the `UPDATE`.
 * 3. The three collectors run on the same transaction, in a fixed order: the bank register, the
 *    sanctions list, the contact domain. A reading they refuse because one is already active is
 *    read back and reused — but only while it is fresh, and only when its outcome is one its kind
 *    may record, because a stale `no_match` from the sanctions list accepted as current is a false
 *    approval.
 * 4. The PDP judges the three outcomes. Allow is `auto_approve`. A deny becomes `auto_decline` only
 *    when the sanctions screening positively matched; any other deny leaves the application
 *    `collecting` for a person. Neither "not in the bank register" nor "a contact at a free or
 *    throwaway provider" is evidence of anything wrong, and an automatic refusal needs evidence.
 * 5. Only a decision writes the application row, and a write that does not land rolls the whole run
 *    back, signals included. A deferral commits the signals and nothing else, so the next run finds
 *    them `already_active` and reuses them.
 *
 * What it does not do: write to the audit chain, provision a workspace, notify anybody, or sign an
 * evidence record. Each of those is separate work. It never throws.
 */
export function createAdmissionOrchestrator(config: OrchestratorConfig): AdmissionOrchestrator {
  const clock = config.clock;
  const policyEngine = config.policyEngine;
  const platformId = config.platformId;
  const policies = config.policies;
  const collectorConfig = Object.freeze({
    clock,
    idSource: config.idSource,
    signalTtlMs: config.signalTtlMs,
  });
  const kzBvuCollector = createKzBvuRegistryCollector(collectorConfig);
  const ofacCollector = createOfacSdnCollector(collectorConfig);
  const emailDomainCollector = createEmailDomainCollector(collectorConfig);

  return Object.freeze({
    async orchestrate(db: Database, input: OrchestrateInput): Promise<OrchestrateResult> {
      const parsed = inputSchema.safeParse(input);
      if (!parsed.success) {
        return REFUSED.invalid_input;
      }
      const { applicationId } = parsed.data;

      /**
       * Read once, for the decision instant, the PDP's snapshot date and the freshness of a reused
       * reading. A clock that is not telling the time is the caller's configuration being wrong,
       * which `unavailable` says; rounding it would store a `decided_at` that looks right.
       */
      let now: number;
      try {
        now = clock().getTime();
      } catch {
        return REFUSED.unavailable;
      }
      if (!Number.isInteger(now) || Math.abs(now) > MAX_DATE_MS) {
        return REFUSED.unavailable;
      }

      try {
        return await db.transaction(
          async (tx) => {
            const timeout = sql.raw(`'${String(TRANSACTION_TIMEOUT_MS)}ms'`);
            await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
            await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);

            const applications = await tx
              .select({
                state: tenantApplications.state,
                applicantSub: tenantApplications.applicantSub,
                orgIdentifierType: tenantApplications.orgIdentifierType,
                orgIdentifierValue: tenantApplications.orgIdentifierValue,
                orgLegalName: tenantApplications.orgLegalName,
                orgCountry: tenantApplications.orgCountry,
              })
              .from(tenantApplications)
              .where(eq(tenantApplications.id, applicationId))
              .for("update");
            const application = applications[0];
            if (application === undefined) {
              return REFUSED.application_not_found;
            }
            if (application.state !== COLLECTING_STATE) {
              return REFUSED.application_not_collecting;
            }
            if (application.orgIdentifierType !== KZ_BIN) {
              // The MVP screens a Kazakh BIN and nothing else. A generic identifier has no
              // collector yet, so there is nothing to decide on and nothing is recorded.
              return deferred(
                applicationId,
                "non_kz_identifier",
                NOT_COLLECTED,
                NOT_COLLECTED,
                NOT_COLLECTED,
              );
            }

            const kzResult = await kzBvuCollector.collect(tx, {
              applicationId,
              bin: application.orgIdentifierValue,
            });
            const kz = await resolveSignal(tx, applicationId, KZ_KIND, kzResult, now);
            if (kz === undefined) {
              // Stop here. A refusal caused by a failed statement has already aborted the
              // transaction, and the next collector's first statement would fail on it.
              return deferred(
                applicationId,
                "collector_unavailable",
                NOT_COLLECTED,
                NOT_COLLECTED,
                NOT_COLLECTED,
              );
            }

            const ofacResult = await ofacCollector.collect(tx, {
              applicationId,
              legalName: application.orgLegalName,
            });
            const ofac = await resolveSignal(tx, applicationId, OFAC_KIND, ofacResult, now);
            if (ofac === undefined) {
              return deferred(
                applicationId,
                "collector_unavailable",
                kz,
                NOT_COLLECTED,
                NOT_COLLECTED,
              );
            }

            const emailResult = await emailDomainCollector.collect(tx, {
              applicationId,
              applicantSub: application.applicantSub,
            });
            const emailDomain = await resolveSignal(
              tx,
              applicationId,
              EMAIL_DOMAIN_KIND,
              emailResult,
              now,
            );
            if (emailDomain === undefined) {
              // The decision depends on this reading too: without it there is nothing to approve on.
              return deferred(applicationId, "collector_unavailable", kz, ofac, NOT_COLLECTED);
            }

            const request: AdmissionAuthzRequest = {
              principal: { type: "Application", id: applicationId },
              action: "approveAdmission",
              resource: { type: "Platform", id: platformId },
              context: { snapshotDate: formatSnapshotDate(now) },
            };
            const applicationEntity: ApplicationEntity = {
              uid: { type: "Application", id: applicationId },
              attrs: {
                bin: application.orgIdentifierValue,
                country: application.orgCountry,
                kzBvuOutcome: kz.outcome,
                ofacOutcome: ofac.outcome,
                emailDomainOutcome: emailDomain.outcome,
              },
            };
            const platformEntity: PlatformEntity = {
              uid: { type: "Platform", id: platformId },
              attrs: { deploymentId: platformId },
            };

            let decision: AuthzDecision;
            try {
              decision = policyEngine.authorize(request, {
                policies,
                schema: buildAdmissionSchemaV1(),
                entities: [applicationEntity, platformEntity],
              });
            } catch {
              return deferred(applicationId, "pdp_error", kz, ofac, emailDomain);
            }

            const routed = mapPdpToOutcome(decision, ofac.outcome);
            if (routed.kind === "deferred") {
              return deferred(applicationId, routed.reason, kz, ofac, emailDomain);
            }

            const decidedAt = new Date(now);
            const updated = await tx
              .update(tenantApplications)
              .set({ state: DECIDED_STATE, decisionOutcome: routed.outcome, decidedAt })
              .where(
                and(
                  eq(tenantApplications.id, applicationId),
                  eq(tenantApplications.state, COLLECTING_STATE),
                ),
              )
              .returning({ id: tenantApplications.id });
            if (updated.length !== 1) {
              // Thrown, not returned: a return would commit the signals this run inserted beside a
              // decision that did not land. Under the row lock this cannot happen; the guard is
              // here so that if it ever does, nothing is half-written.
              throw new PostWriteRefusal();
            }

            return Object.freeze({
              kind: "decided" as const,
              applicationId,
              outcome: routed.outcome,
              decidedAt,
              pdpReasons: Object.freeze([...decision.reasons].sort()),
              signals: Object.freeze([
                summary(KZ_KIND, kz),
                summary(OFAC_KIND, ofac),
                summary(EMAIL_DOMAIN_KIND, emailDomain),
              ]),
            });
          },
          { isolationLevel: "serializable" },
        );
      } catch (error) {
        if (!(error instanceof PostWriteRefusal)) {
          process.stderr.write(
            `${JSON.stringify({
              admission_orchestrator_unavailable: true,
              sqlstate: sqlStateOf(error) ?? null,
            })}\n`,
          );
        }
        return REFUSED.unavailable;
      }
    },
  });
}

type Routed =
  | { readonly kind: "decided"; readonly outcome: "auto_approve" | "auto_decline" }
  | { readonly kind: "deferred"; readonly reason: "incomplete_signals" | "pdp_error" };

/**
 * The PDP's answer, routed fail-safe.
 *
 * An allow is an approval only when it is the allow the engine promises — error-free and naming at
 * least one policy; anything else is a PDP that cannot be trusted this run. A deny is a refusal only
 * on positive evidence, which today means one thing: the sanctions list matched. Every other deny —
 * the register did not know the BIN, a screening was inconclusive or failed — goes to a person.
 */
export function mapPdpToOutcome(decision: AuthzDecision, ofacOutcome: AdmissionOutcome): Routed {
  if (decision.errors.length > 0) {
    return { kind: "deferred", reason: "pdp_error" };
  }
  if (decision.decision === "allow") {
    return decision.reasons.length > 0
      ? { kind: "decided", outcome: "auto_approve" }
      : { kind: "deferred", reason: "pdp_error" };
  }
  if (ofacOutcome === "match") {
    return { kind: "decided", outcome: "auto_decline" };
  }
  return { kind: "deferred", reason: "incomplete_signals" };
}

type SignalKind = SignalSummary["kind"];

type Reading = {
  readonly outcome: Exclude<SignalSummary["outcome"], "not_collected">;
  readonly signalId: string;
};

/**
 * One collector's answer as a reading the PDP can use, or `undefined` when there is none.
 *
 * `already_active` is not a failure: an earlier run recorded this kind and the partial unique index
 * kept it. That row is read back and used — if it is still fresh and has the shape the table
 * promises, including an outcome its kind may record (`tenant_application_signals_outcome_matches_
 * kind`). The freshness test is both in the query and on the row, because the row is what the
 * decision is made from.
 */
async function resolveSignal(
  tx: DatabaseTransaction,
  applicationId: string,
  kind: SignalKind,
  result:
    | { readonly ok: true; readonly signalId: string; readonly outcome: Reading["outcome"] }
    | { readonly ok: false; readonly code: string },
  now: number,
): Promise<Reading | undefined> {
  if (result.ok) {
    return { outcome: result.outcome, signalId: result.signalId };
  }
  if (result.code !== "already_active") {
    return undefined;
  }
  const rows = await tx
    .select({
      id: tenantApplicationSignals.id,
      outcome: tenantApplicationSignals.outcome,
      expiresAt: tenantApplicationSignals.expiresAt,
    })
    .from(tenantApplicationSignals)
    .where(
      and(
        eq(tenantApplicationSignals.applicationId, applicationId),
        eq(tenantApplicationSignals.signalKind, kind),
        isNull(tenantApplicationSignals.supersededAt),
        gt(tenantApplicationSignals.expiresAt, new Date(now)),
      ),
    )
    .limit(1);
  const row = rows[0];
  if (row === undefined) {
    return undefined;
  }
  if (!(row.expiresAt instanceof Date) || !(row.expiresAt.getTime() > now)) {
    return undefined;
  }
  if (typeof row.id !== "string" || !SIGNAL_ID_PATTERN.test(row.id)) {
    return undefined;
  }
  const outcome = readingOutcome(kind, row.outcome);
  if (outcome === undefined) {
    return undefined;
  }
  return { outcome, signalId: row.id };
}

/**
 * The outcomes each kind may record: the mirror of `tenant_application_signals_outcome_matches_kind`
 * (migration 0017). A reused row whose outcome is not its kind's is not a reading of that kind.
 */
const OUTCOMES_OF_KIND: Readonly<Record<SignalKind, readonly Reading["outcome"][]>> = Object.freeze(
  {
    kz_bvu_registry: Object.freeze(["match", "no_match", "inconclusive", "error"] as const),
    ofac_sdn: Object.freeze(["match", "no_match", "inconclusive", "error"] as const),
    email_domain: Object.freeze([
      "corporate",
      "free_webmail",
      "disposable",
      "inconclusive",
      "error",
    ] as const),
  },
);

function readingOutcome(kind: SignalKind, value: unknown): Reading["outcome"] | undefined {
  return OUTCOMES_OF_KIND[kind].find((outcome) => outcome === value);
}

const NOT_COLLECTED = undefined;

function summary(kind: SignalKind, reading: Reading | undefined): SignalSummary {
  return reading === undefined
    ? Object.freeze({ kind, outcome: "not_collected" as const, signalId: null })
    : Object.freeze({ kind, outcome: reading.outcome, signalId: reading.signalId });
}

function deferred(
  applicationId: string,
  reason: OrchestrateDeferred["reason"],
  kz: Reading | undefined,
  ofac: Reading | undefined,
  emailDomain: Reading | undefined,
): OrchestrateDeferred {
  return Object.freeze({
    kind: "deferred" as const,
    applicationId,
    reason,
    signals: Object.freeze([
      summary(KZ_KIND, kz),
      summary(OFAC_KIND, ofac),
      summary(EMAIL_DOMAIN_KIND, emailDomain),
    ]),
  });
}

/** `YYYY-MM-DD` of the run's instant, in UTC: the day the readings were judged on. */
function formatSnapshotDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/** A write that must roll the run back. Caught at the boundary and answered `unavailable`. */
class PostWriteRefusal extends Error {
  public constructor() {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
  }
}

const COLLECTING_STATE = "collecting";
const DECIDED_STATE = "decided";
const KZ_BIN = "kz_bin";
const KZ_KIND = "kz_bvu_registry";
const OFAC_KIND = "ofac_sdn";
const EMAIL_DOMAIN_KIND = "email_domain";

/** The same bound the control-plane writers give their own transactions. */
const TRANSACTION_TIMEOUT_MS = 5000;

/** The range `Date` can hold, so `new Date(now)` is never `Invalid Date`. */
const MAX_DATE_MS = 8_640_000_000_000_000;

const SIGNAL_ID_PATTERN = /^sig_[A-Za-z0-9_-]{22}$/;

/** Strict: a field the orchestrator does not read is something the caller believed it would. */
const inputSchema = z.strictObject({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
});

const REFUSED = Object.freeze({
  invalid_input: Object.freeze({ kind: "refused" as const, code: "invalid_input" as const }),
  application_not_found: Object.freeze({
    kind: "refused" as const,
    code: "application_not_found" as const,
  }),
  application_not_collecting: Object.freeze({
    kind: "refused" as const,
    code: "application_not_collecting" as const,
  }),
  unavailable: Object.freeze({ kind: "refused" as const, code: "unavailable" as const }),
} satisfies Record<string, OrchestrateRefused>);

/**
 * Copy of `apps/control-plane/src/lib/sql-errors.ts`, as in the collectors; extract to
 * `packages/db` in the step that is allowed to edit all of them. Only the SQLSTATE is read: the
 * statement and its bound parameters live in the message, and they carry the applicant's data.
 */
function sqlStateOf(error: unknown): string | undefined {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const code: unknown = Object.getOwnPropertyDescriptor(current, "code")?.value;
    if (typeof code === "string") {
      return code;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}
