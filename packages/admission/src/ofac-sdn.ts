import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, isNull } from "drizzle-orm";
import { z } from "zod";

import { normalizeNameForScreening } from "./name-normalization";
import { OFAC_SDN_ENTRY_COUNT, OFAC_SDN_INDEX, OFAC_SDN_SNAPSHOT_DATE } from "./ofac-sdn-data";
import type {
  CollectOfacSdnInput,
  CollectOfacSdnResult,
  CollectorConfig,
  OfacSdnCollector,
} from "./types";

/**
 * The `ofac_sdn` collector: is the legal name the applicant stated on the Treasury's Specially
 * Designated Nationals list?
 *
 * One reading, one row, inside the caller's transaction, in the same order as
 * `kz-bvu-registry.ts` and for the same reasons: the input is checked before the database is
 * touched, the application is read `FOR UPDATE` for the lock rather than for the row, an existing
 * active signal refuses as a courtesy while the partial unique index is what actually decides it,
 * and the lookup is a `Map.get` over a pinned snapshot with no network call at decision time.
 *
 * Two things are specific to this collector and neither is cosmetic.
 *
 * **`no_match` is the dangerous answer here, not `match`.** The register collector's short snapshot
 * refuses applicants it should have approved; this one's short snapshot approves applicants it
 * should have stopped, because the admission policy reads `no_match` as "not sanctioned". The
 * snapshot's own doc comment carries the full argument. What this file does about it is put
 * `snapshot_entry_count` next to `snapshot_date` in **every** payload, match and no-match alike, so
 * a reading states the size of the list it was taken against and a `no_match` cannot be read as a
 * clearance by someone who never saw this code.
 *
 * **`screened_name_normalized` is in every payload too.** Screening is exact-after-normalisation, so
 * the only way to reconstruct a decision months later is to know which key was looked up. A row
 * holding `no_match` and nothing else records that a check happened and not what it checked.
 *
 * What it does not do: commit, roll back, write to the audit chain, or throw. Nobody's rights change
 * when a name is looked up, so there is no `audit_events` row, and the evidence is the append-only
 * signal row itself. The insert is the last thing that happens, so no refusal is ever decided after
 * a write and there is nothing to roll back.
 *
 * Recommended `signalTtlMs` for this source is 24 hours — OFAC amends the list continuously, and a
 * week-old sanctions screening accepted as fresh is a false approval. That is documentation and not
 * a default: the caller states the lifetime, as `CollectorConfig` explains.
 */
export function createOfacSdnCollector(config: CollectorConfig): OfacSdnCollector {
  const clock = config.clock;
  const idSource = config.idSource;
  const signalTtlMs = config.signalTtlMs;

  return Object.freeze({
    async collect(
      tx: DatabaseTransaction,
      input: CollectOfacSdnInput,
    ): Promise<CollectOfacSdnResult> {
      const parsed = inputSchema.safeParse(input);
      if (!parsed.success) {
        return REFUSED.invalid_input;
      }
      const { applicationId, legalName } = parsed.data;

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

        /**
         * Normalised once. The same string is the lookup key and the `screened_name_normalized` the
         * row carries, so the payload cannot claim a key the index was not asked for — which is the
         * whole point of recording it.
         */
        const screenedName = normalizeNameForScreening(legalName);
        const entry = OFAC_SDN_INDEX.get(screenedName);
        const outcome = entry === undefined ? "no_match" : "match";
        const sdnEntry = entry ?? null;
        /**
         * The listing's public identifiers and the version of the list, and nothing else. OFAC also
         * publishes each listing's address, and for a person its date and place of birth and its
         * document numbers; none of that changes the answer to "is this name on the list", and a
         * signal payload is read by people with no reason to see it. The table enforces only that
         * this is a JSON object, so the restraint lives at this line.
         */
        const payload =
          entry === undefined
            ? {
                screened_name_normalized: screenedName,
                snapshot_date: OFAC_SDN_SNAPSHOT_DATE,
                snapshot_entry_count: OFAC_SDN_ENTRY_COUNT,
              }
            : {
                matched_sdn_uid: entry.sdnUid,
                matched_name: entry.primaryName,
                matched_entity_type: entry.entityType,
                // A copy. The entry's array is frozen, and handing the frozen array itself to
                // drizzle would put the snapshot's own object inside a serialised row.
                matched_programs: [...entry.programs],
                matched_country: entry.country,
                screened_name_normalized: screenedName,
                snapshot_date: OFAC_SDN_SNAPSHOT_DATE,
                snapshot_entry_count: OFAC_SDN_ENTRY_COUNT,
              };

        /**
         * Whole milliseconds, because `tenant_application_signals_collected_at_ms` refuses anything
         * finer. A `Date` cannot carry a fraction — its constructor truncates — so what this guard
         * catches is a clock that is not telling the time: an object typed as a `Date` whose
         * `getTime` returns a fraction, `NaN` or `Infinity`. Refused rather than rounded, because
         * rounding a wrong clock stores a timestamp that is wrong and looks right, and a decision is
         * later reconstructed from it.
         */
        const collectedAtMs = clock().getTime();
        if (!Number.isInteger(collectedAtMs)) {
          return REFUSED.unavailable;
        }
        const collectedAt = new Date(collectedAtMs);
        const expiresAt = new Date(collectedAtMs + ttl.data);

        /**
         * Checked here, not left to the column. `tenant_application_signals_id_shape` would catch a
         * broken `idSource` too, but as a `23514` indistinguishable from a database fault — and this
         * is the caller's own configuration being wrong, which `unavailable` says.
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
          sdnEntry,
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
            ofac_sdn_collector_unavailable: true,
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
const SIGNAL_KIND = "ofac_sdn";

/** `collector:version`, matching `tenant_application_signals_source_format`. */
const SOURCE = "ofac_sdn:v1";

const UNIQUE_VIOLATION = "23505";

const SIGNAL_ID_PATTERN = /^sig_[A-Za-z0-9_-]{22}$/;

/**
 * Strict, so a caller that passed a field this collector does not read is refused rather than
 * quietly ignored: the extra field is something it believed would be recorded.
 *
 * `legalName` is bounded at 256 to match `tenant_applications_org_legal_name_shape`, and the two
 * measure slightly differently — zod counts UTF-16 code units, PostgreSQL's `length` counts
 * characters — so a name made of astral characters is refused here a little before the column would
 * refuse it. That direction is the safe one.
 *
 * The refinement is what keeps an input of pure punctuation out of the index. `"!!!"` normalises to
 * the empty string, and a lookup on it would answer `no_match` — a row that reads like a screening
 * of something, when nothing was screened. `invalid_input` says what happened.
 */
const inputSchema = z.strictObject({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
  legalName: z
    .string()
    .min(1)
    .max(256)
    .refine((name) => normalizeNameForScreening(name) !== ""),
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
 * Copy of `apps/control-plane/src/lib/sql-errors.ts`, as in `kz-bvu-registry.ts`; extract to
 * `packages/db` in the step that is allowed to edit both collectors.
 *
 * It is a copy rather than an import because that file lives in an application, which a package
 * cannot depend on. The original's own doc comment is the reason to keep these in step: a writer
 * that read something other than the SQLSTATE off a failed query would be reading the statement and
 * its bound parameters.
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
