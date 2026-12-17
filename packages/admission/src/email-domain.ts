import {
  tenantApplications,
  tenantApplicationSignals,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { and, eq, isNull } from "drizzle-orm";
import { z } from "zod";

import {
  classifyEmailDomain,
  DISPOSABLE_COUNT,
  EMAIL_DOMAIN_SNAPSHOT_DATE,
  FREE_WEBMAIL_COUNT,
} from "./email-domain-data";
import type {
  CollectEmailDomainInput,
  CollectEmailDomainResult,
  CollectorConfig,
  EmailDomainCollector,
} from "./types";

/**
 * The `email_domain` collector: is the address the applicant gave as its contact at a domain
 * anybody can get a mailbox at?
 *
 * One reading, one row, inside the caller's transaction, in the same order as `ofac-sdn.ts` and for
 * the same reasons: the input is checked before the database is touched, the application is read
 * `FOR UPDATE` for the lock rather than for the row, an existing active signal refuses as a courtesy
 * while the partial unique index is what actually decides it, and the lookup is a `Set.has` over a
 * pinned snapshot with no network call at decision time — no DNS, no MX, no WHOIS.
 *
 * Three outcomes, and only one of them lets the admission policy approve on its own:
 *
 * - `disposable` — a throwaway inbox service. A bank does not apply from one.
 * - `free_webmail` — a free provider. A real bank's officer might, but a person should look.
 * - `corporate` — on neither list. **Not a finding**: the snapshot is curated and short, so a free
 *   provider it was never told about reads `corporate` too. `email-domain-data.ts` carries the
 *   argument. What this file does about it is put `screened_domain`, `snapshot_date` and the size of
 *   both lists into **every** payload, so a `corporate` row cannot be read as "the applicant owns
 *   this domain" by someone who never saw this code.
 *
 * None of the three is evidence of wrongdoing, so none of them can refuse an application: the
 * orchestrator declines automatically only on a sanctions match. A free or throwaway contact sends
 * the application to a person, exactly as an unknown BIN does.
 *
 * What it does not do: commit, roll back, write to the audit chain, or throw. The insert is the last
 * thing that happens, so no refusal is ever decided after a write.
 *
 * Recommended `signalTtlMs` for this source is 30 days: who runs a mail domain changes slowly, and
 * the snapshot changes only when this file does. That is documentation and not a default: the
 * caller states the lifetime, as `CollectorConfig` explains.
 */
export function createEmailDomainCollector(config: CollectorConfig): EmailDomainCollector {
  const clock = config.clock;
  const idSource = config.idSource;
  const signalTtlMs = config.signalTtlMs;

  return Object.freeze({
    async collect(
      tx: DatabaseTransaction,
      input: CollectEmailDomainInput,
    ): Promise<CollectEmailDomainResult> {
      const parsed = inputSchema.safeParse(input);
      if (!parsed.success) {
        return REFUSED.invalid_input;
      }
      const { applicationId, applicantSub } = parsed.data;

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
         * Derived once. The same string is the lookup key and the `screened_domain` the row
         * carries, so the payload cannot claim a domain the lists were not asked about.
         */
        const screenedDomain = domainOf(applicantSub);
        const outcome = classifyEmailDomain(screenedDomain);
        const payload = {
          screened_domain: screenedDomain,
          snapshot_date: EMAIL_DOMAIN_SNAPSHOT_DATE,
          free_webmail_count: FREE_WEBMAIL_COUNT,
          disposable_count: DISPOSABLE_COUNT,
        };

        /**
         * Whole milliseconds, because `tenant_application_signals_collected_at_ms` refuses anything
         * finer; a clock that is not telling the time is refused rather than rounded, as in
         * `ofac-sdn.ts`.
         */
        const collectedAtMs = clock().getTime();
        if (!Number.isInteger(collectedAtMs)) {
          return REFUSED.unavailable;
        }
        const collectedAt = new Date(collectedAtMs);
        const expiresAt = new Date(collectedAtMs + ttl.data);

        /** The caller's configuration being wrong, which `unavailable` says, not a `23514`. */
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
          screenedDomain,
          collectedAt,
          expiresAt,
        });
      } catch (error) {
        if (sqlStateOf(error) === UNIQUE_VIOLATION) {
          // Another writer inserted the active signal between this one's SELECT and its INSERT.
          return REFUSED.already_active;
        }
        process.stderr.write(
          `${JSON.stringify({
            email_domain_collector_unavailable: true,
            sqlstate: sqlStateOf(error) ?? null,
          })}\n`,
        );
        return REFUSED.unavailable;
      }
    },
  });
}

/**
 * The part of the address after its last `@`, NFC-normalised and lower-cased. The last `@`, because
 * a quoted local part may itself contain one; the domain never does.
 */
export function domainOf(address: string): string {
  return address
    .slice(address.lastIndexOf("@") + 1)
    .normalize("NFC")
    .toLowerCase();
}

/** The one state in which a reading may be recorded. */
const COLLECTING_STATE = "collecting";

/** Matches `tenant_application_signals_signal_kind_known` (migration 0017). */
const SIGNAL_KIND = "email_domain";

/** `collector:version`, matching `tenant_application_signals_source_format`. */
const SOURCE = "email_domain:v1";

const UNIQUE_VIOLATION = "23505";

const SIGNAL_ID_PATTERN = /^sig_[A-Za-z0-9_-]{22}$/;

/**
 * Strict, so a field this collector does not read is refused rather than quietly ignored.
 *
 * The refinement is what keeps a malformed address from being classified at all: with no `@`, or
 * nothing after the last one, or whitespace in what follows it, there is no domain, and a lookup on
 * the empty string would answer `corporate` — a row that reads like a clean classification of
 * something when nothing was classified. `invalid_input` says what happened, and the orchestrator
 * defers rather than approving on it.
 */
const inputSchema = z.strictObject({
  applicationId: z.string().regex(/^app_[A-Za-z0-9_-]{22}$/),
  applicantSub: z
    .string()
    .min(1)
    .max(256)
    .refine((address) => {
      if (!address.includes("@")) return false;
      const domain = domainOf(address);
      return domain !== "" && !/\s/u.test(domain);
    }),
});

/** At least a millisecond, and short of the range `Date` can hold, as in `ofac-sdn.ts`. */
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
 * Copy of `apps/control-plane/src/lib/sql-errors.ts`, as in the other two collectors; only the
 * SQLSTATE is read, because the statement and its bound parameters carry the applicant's data.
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
