import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, isNull } from "drizzle-orm";
import { z } from "zod";

import { KZ_BVU_REGISTRY, KZ_BVU_SNAPSHOT_DATE } from "./kz-bvu-registry-data";
import type {
  CollectKzBvuRegistryInput,
  CollectKzBvuRegistryResult,
  CollectorConfig,
  KzBvuRegistryCollector,
} from "./types";

/**
 * The `kz_bvu_registry` collector: does the BIN the applicant stated belong to a licensed Kazakh
 * second-tier bank?
 *
 * One reading, one row, inside the caller's transaction. The order of its four decisions is the
 * whole of its reasoning, and each step exists because the one before it cannot do its job:
 *
 * 1. The input is checked before the database is touched at all, so a malformed id never becomes a
 *    query and a malformed BIN never becomes a `no_match` that looks like a finding.
 * 2. The application is read `FOR UPDATE`. Not for the row, which is one column, but for the lock:
 *    without it the state could move from `collecting` to `decided` between this read and the
 *    insert, and the signal would land against a decision already taken.
 * 3. An existing active signal of this kind refuses. This is a courtesy, not the guarantee —
 *    `tenant_application_signals_active_kind_key` is the partial unique index that actually decides
 *    it, and a concurrent writer that wins the race is caught at the insert instead (`23505`).
 * 4. The lookup is a `Map.get` over a pinned snapshot. There is no network call here by design: a
 *    collector that reached out to a register at decision time would make the same application
 *    screen differently on two days with no record of why, and the air-gapped deployment has no
 *    route out anyway.
 *
 * What it does not do: commit, roll back, write to the audit chain, or throw. It is not a governance
 * action — nobody's rights change when a BIN is looked up — so there is no `audit_events` row, and
 * the evidence it leaves is the append-only signal row itself. A refusal decided after the insert
 * does not exist, so there is no post-write refusal to roll back either: the insert is the last
 * thing that happens.
 */
export function createKzBvuRegistryCollector(config: CollectorConfig): KzBvuRegistryCollector {
  const clock = config.clock;
  const idSource = config.idSource;
  const signalTtlMs = config.signalTtlMs;

  return Object.freeze({
    async collect(
      tx: DatabaseTransaction,
      input: CollectKzBvuRegistryInput,
    ): Promise<CollectKzBvuRegistryResult> {
      const parsed = inputSchema.safeParse(input);
      if (!parsed.success) {
        return REFUSED.invalid_input;
      }
      const { applicationId, bin } = parsed.data;

      const ttl = ttlSchema.safeParse(signalTtlMs);
      if (!ttl.success) {
        return REFUSED.unavailable;
      }

      try {
        const applications = await tx
          .select({ state: tenantApplications.state })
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

        const active = await tx
          .select({ id: tenantApplicationSignals.id })
          .from(tenantApplicationSignals)
          .where(
            and(
              eq(tenantApplicationSignals.applicationId, applicationId),
              eq(tenantApplicationSignals.signalKind, SIGNAL_KIND),
              isNull(tenantApplicationSignals.supersededAt),
            ),
          )
          .limit(1);
        if (active.length > 0) {
          return REFUSED.already_active;
        }

        const bank = KZ_BVU_REGISTRY.get(bin);
        const outcome = bank === undefined ? "no_match" : "match";
        const bankName = bank?.name ?? null;
        /**
         * The applicant's own public identifiers and the version of the register, and nothing else.
         * `matched_bin` is the BIN the applicant stated about itself, which is printed on its
         * invoices; there is no raw personal data and no state identifier of a person here, and the
         * table enforces only that this is a JSON object, so the restraint lives at this line.
         */
        const payload =
          bank === undefined
            ? { snapshot_date: KZ_BVU_SNAPSHOT_DATE }
            : {
                matched_name: bank.name,
                matched_bin: bank.bin,
                snapshot_date: KZ_BVU_SNAPSHOT_DATE,
              };

        /**
         * Whole milliseconds, because `tenant_application_signals_collected_at_ms` refuses anything
         * finer.
         *
         * A `Date` built from a sub-millisecond instant cannot violate that CHECK — the constructor
         * truncates, so `new Date(t + 0.75).getTime()` is already `t`, and a `Math.floor` here would
         * be a line nothing could reach. What can violate it is a clock that is not really telling
         * the time: an object typed as a `Date` whose `getTime` returns a fraction, which is also how
         * a stopped or absent clock arrives (`NaN`, `Infinity`). Those are refused rather than
         * rounded, because rounding a clock that is wrong about the time stores a timestamp that is
         * wrong and looks right, and a decision is later reconstructed from it.
         */
        const collectedAtMs = clock().getTime();
        if (!Number.isInteger(collectedAtMs)) {
          return REFUSED.unavailable;
        }
        const collectedAt = new Date(collectedAtMs);
        const expiresAt = new Date(collectedAtMs + ttl.data);

        /**
         * The id is checked here, not left to the column. `tenant_application_signals_id_shape`
         * would catch a broken `idSource` too, but as a `23514` indistinguishable from a database
         * fault — and this is the caller's own configuration being wrong, which `unavailable` says.
         */
        const signalId = idSource();
        if (!SIGNAL_ID_PATTERN.test(signalId)) {
          return REFUSED.unavailable;
        }

        await tx.insert(tenantApplicationSignals).values({
          id: signalId,
          applicationId,
          signalKind: SIGNAL_KIND,
          outcome,
          payload,
          source: SOURCE,
          collectedAt,
          expiresAt,
        });

        return Object.freeze({
          ok: true as const,
          signalId,
          outcome,
          bankName,
          collectedAt,
          expiresAt,
        });
      } catch (error) {
        if (sqlStateOf(error) === UNIQUE_VIOLATION) {
          // Another writer inserted the active signal between this one's SELECT and its INSERT. The
          // partial unique index is what decided it, and the answer is the one the SELECT would
          // have given a moment later.
          return REFUSED.already_active;
        }
        process.stderr.write(
          `${JSON.stringify({
            kz_bvu_collector_unavailable: true,
            sqlstate: sqlStateOf(error) ?? null,
          })}\n`,
        );
        return REFUSED.unavailable;
      }
    },
  });
}

/** The one state in which a reading may be recorded. */
const COLLECTING_STATE = "collecting";

/** Matches `tenant_application_signals_signal_kind_known`. */
const SIGNAL_KIND = "kz_bvu_registry";

/** `collector:version`, matching `tenant_application_signals_source_format`. */
const SOURCE = "kz_bvu_registry:v1";

const UNIQUE_VIOLATION = "23505";

const SIGNAL_ID_PATTERN = /^sig_[A-Za-z0-9_-]{22}$/;

/**
 * Strict, so a caller that passed a field this collector does not read is refused rather than
 * quietly ignored: the extra field is something it believed would be recorded.
 */
const inputSchema = z.strictObject({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
  bin: z.string().regex(/^[0-9]{12}$/),
});

/**
 * At least a millisecond, and short of the range `Date` can hold. `expires_at > collected_at` is a
 * CHECK, so a zero or negative lifetime is a row the database would refuse; a lifetime large enough
 * to overflow the date would be an `Invalid Date` the driver would refuse differently.
 */
const ttlSchema = z.int().min(1).max(8_640_000_000_000_000);

const REFUSED = Object.freeze({
  invalid_input: Object.freeze({ ok: false as const, code: "invalid_input" as const }),
  application_not_found: Object.freeze({
    ok: false as const,
    code: "application_not_found" as const,
  }),
  application_not_collecting: Object.freeze({
    ok: false as const,
    code: "application_not_collecting" as const,
  }),
  already_active: Object.freeze({ ok: false as const, code: "already_active" as const }),
  unavailable: Object.freeze({ ok: false as const, code: "unavailable" as const }),
});

/**
 * Copy of `apps/control-plane/src/lib/sql-errors.ts`; extract to `packages/db` when both need it.
 *
 * It is a copy rather than an import because that file lives in an application, which a package
 * cannot depend on, and moving it into `packages/db` would edit four control-plane writers in a step
 * that is meant to add one collector. The original's own doc comment is the reason to keep these
 * two in step: a writer that read something other than the SQLSTATE off a failed query would be
 * reading the statement and its bound parameters.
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
