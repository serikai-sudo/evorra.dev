import { sql } from "drizzle-orm";
import {
  check,
  foreignKey,
  index,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";

import { msPrecision, msTimestamp, oneOf, safeText } from "./agent-columns";
import { tenantApplications } from "./tenant-applications";

/**
 * The signals a collector can produce. Closed here and extended by a migration, never by a writer:
 * a kind the database has not been told about is a reading nobody can interpret.
 */
const SIGNAL_KINDS = [
  "kz_bvu_registry",
  "ofac_sdn",
  "domain_whois",
  "email_mx",
  "corporate_website",
  "email_domain",
] as const;

/**
 * What a register lookup says. `error` is a reading too — a screening that failed is not a clean
 * one.
 */
const LOOKUP_OUTCOMES = ["match", "no_match", "inconclusive", "error"] as const;

/**
 * What a classification of the applicant's contact domain says (migration 0017). `corporate` is
 * "on neither list", not a finding; see `packages/admission/src/email-domain-data.ts`.
 */
const EMAIL_DOMAIN_OUTCOMES = [
  "corporate",
  "free_webmail",
  "disposable",
  "inconclusive",
  "error",
] as const;

/** Every outcome any kind may record: the union of the two vocabularies above. */
const OUTCOMES = [
  "match",
  "no_match",
  "inconclusive",
  "error",
  "corporate",
  "free_webmail",
  "disposable",
] as const;

/**
 * The external readings collected about a `tenant_applications` row.
 *
 * `tenant_applications` (0012) holds the application and the verdict. It deliberately holds no
 * grounds: a register that records only "declined" cannot be audited and cannot be decided by a
 * policy. This table holds the grounds. When an application moves to `collecting`, a collector runs
 * a series of checks — is the BIN in the KZ BVU register, is there an OFAC/SDN hit, does the
 * domain's WHOIS agree with the legal name, does the address resolve, does the corporate site
 * fingerprint match — and each one lands here as a row. An admission policy reads these rows as
 * attributes and reaches a decision from them. Without signals the decision is not made at all,
 * which is what makes this table the floor the rest of the admission path stands on.
 *
 * **Six kinds, extended by migration rather than by code.** `signal_kind` is a CHECK over a closed
 * list, as every closed set in this schema is (`oneOf`, never a PostgreSQL enum type). A new
 * source of truth therefore arrives as a migration that a reviewer reads, not as a string a
 * collector invents: a kind the database does not know is a reading no policy can be written
 * against, and one that silently widens what "we checked everything" means.
 *
 * **`payload` must be a jsonb object, and the CHECK says so.** Cedar reaches into attributes by
 * name, so a predicate is written as `payload.<field>`. Against a scalar or an array that lookup
 * does not fail loudly — it simply never resolves, and a `forbid` that never resolves is a `forbid`
 * that never fires. `jsonb_typeof(payload) = 'object'` makes the mapping shape a property of the
 * table rather than a convention the collectors are trusted to keep. The default is `'{}'`, because
 * a reading whose outcome needs no detail is ordinary and should not have to state emptiness.
 *
 * **The payload is a public-fingerprint summary, not raw provider PII**, and no CHECK enforces that
 * — a database cannot tell a hash from a passport number. It is said here because this is the file
 * anybody adding a collector reads: record the register entry's identifier, the matched name, the
 * score, the snapshot date. Encryption at rest and field-level handling are separate work, and
 * until they exist the discipline is the only protection.
 *
 * **`source` is `collector:version`.** A decision made on `ofac_sdn:v1` and a decision made on
 * `ofac_sdn:v2` are not the same decision, even when both say `no_match`. Recording the version
 * means a collector that changes its matching rules can be rolled out without its new readings
 * quietly standing in for the old ones, and means a disputed refusal can be replayed against the
 * collector that actually produced it. The CHECK pins the format so that `source` stays sortable
 * and parseable rather than becoming free text.
 *
 * **`expires_at` is mandatory and has no database default.** A sanctions screening is a snapshot;
 * accepting a week-old one is approving a company nobody has checked, with evidence that says
 * otherwise. The lifetime belongs to the collector — an OFAC snapshot and a WHOIS record do not
 * stay true for the same length of time — so the database has none of its own to apply, exactly as
 * `tenant_applications.expires_at` has none.
 *
 * **Supersede is INSERT plus a one-field UPDATE, never DELETE plus INSERT.** Re-running a signal
 * writes a new row and marks the old one `superseded_at`; the old reading stays in the table. The
 * question an auditor asks is not "what is true now" but "what did you know when you decided", and
 * only a table that keeps the reading the decision was made on can answer it. That is also why
 * `outcome` is immutable: a collector that got it wrong supersedes itself and leaves the wrong
 * reading visible, rather than correcting history in place.
 *
 * **One active signal of each kind per application.** `tenant_application_signals_active_kind_key`
 * is unique over `(application_id, signal_kind)` and partial over `superseded_at IS NULL`. Partial
 * because superseded rows must stay and must not block the next reading — a plain unique constraint
 * would make the second run of a signal impossible, which is the opposite of what supersede is for.
 *
 * `tenant_application_signals_application_id_idx` looks redundant beside it and is not: that index
 * is partial, so it cannot serve "every signal this application ever had, superseded ones
 * included". That read is the one that reconstructs a decision, so it gets an index of its own.
 *
 * **No cascade on the foreign key, and no way to delete the parent.** `tenant_applications`
 * swallows DELETE through a rule, so a cascade would be unreachable code describing a deletion that
 * cannot happen. The foreign key is there to refuse a signal about an application that never
 * existed. `tenant_application_signals_application_id_shape` restates the parent's id shape
 * alongside it, in addition and not instead — the same principle by which 0012 restates the slug
 * predicate `workspaces` already enforces.
 *
 * **Append-only, because a refusal is evidence.** DELETE is swallowed, TRUNCATE raises, and UPDATE
 * reaches `superseded_at` alone — once, from NULL (migration 0013). A superseded row is then fully
 * immutable: the guard refuses every later UPDATE to it, not merely one that would change that
 * column. A reading an UPDATE could rewrite would be a decision whose grounds say whatever suits
 * the person being asked about it.
 *
 * **Relation to security-ir domain 16, stated at its real strength.** Domain 16 is
 * `human-oversight-approval`, priority B, `enforcementTarget: "approval-engine"`,
 * `verificationMethod: "signed-one-time-approval"`. This table is a precondition for an admission
 * decision; it is not that domain's mechanism, which is a signed one-time approval produced by an
 * approval engine that does not exist yet. `coverage.ts` carries no attestation key for 16 at all,
 * and every production caller passes no profile, so 16 reads `not_enforced` today and reads
 * `not_enforced` after this migration. Nothing in `packages/security-ir` is touched by it.
 */
export const tenantApplicationSignals = pgTable(
  "tenant_application_signals",
  {
    /** `sig_` and 16 random bytes in base64url. Assigned by the writer, like every id here. */
    id: text("id").primaryKey(),
    /** The application this reading is about. The foreign key is below, with its own shape CHECK. */
    applicationId: text("application_id").notNull(),
    signalKind: text("signal_kind").notNull(),
    outcome: text("outcome").notNull(),
    /**
     * The collector's detail, as a mapping. A CHECK refuses a scalar or an array: an admission
     * policy reads `payload.<field>`, and that lookup against a non-object never resolves.
     */
    payload: jsonb("payload")
      .notNull()
      .default(sql`'{}'::jsonb`),
    /** `collector:version`, so a v2 reading cannot stand in for the v1 one a decision used. */
    source: text("source").notNull(),
    collectedAt: msTimestamp("collected_at"),
    /**
     * When this reading stops being usable, from the collector's own clock. A stale screening
     * accepted as fresh is a false approval, and the lifetime differs per kind, so the database has
     * none of its own to apply.
     */
    expiresAt: timestamp("expires_at", { withTimezone: true, mode: "date" }).notNull(),
    /** Set once, when a newer reading of the same kind replaces this one. NULL means active. */
    supersededAt: timestamp("superseded_at", { withTimezone: true, mode: "date" }),
  },
  (table) => [
    /**
     * Named explicitly rather than left to drizzle-kit: the generated name
     * `tenant_application_signals_application_id_tenant_applications_id_fk` is 67 bytes and
     * PostgreSQL truncates identifiers at 63, so the migration file would state a constraint name
     * the catalogue does not hold.
     */
    foreignKey({
      name: "tenant_application_signals_application_fk",
      columns: [table.applicationId],
      foreignColumns: [tenantApplications.id],
    }),
    /**
     * One active signal of each kind per application. Partial, because a superseded reading must
     * stay in the table and must not block the next run — a plain unique constraint would make
     * re-collecting a signal impossible, which is what supersede exists to allow.
     */
    uniqueIndex("tenant_application_signals_active_kind_key")
      .on(table.applicationId, table.signalKind)
      .where(sql`${table.supersededAt} is null`),
    /**
     * Not redundant beside the unique index above: that one is partial, so it cannot serve "every
     * signal this application ever had". That read is how a decision is reconstructed.
     */
    index("tenant_application_signals_application_id_idx").on(table.applicationId),
    check("tenant_application_signals_id_shape", sql`${table.id} ~ '^sig_[A-Za-z0-9_-]{22}$'`),
    // The parent's shape, restated in addition to the foreign key and not instead of it — as 0012
    // restates the slug predicate `workspaces` already enforces. A malformed reference is then
    // refused by the column itself, before the lookup.
    check(
      "tenant_application_signals_application_id_shape",
      sql`${table.applicationId} ~ '^app_[A-Za-z0-9_-]{22}$'`,
    ),
    check("tenant_application_signals_signal_kind_known", oneOf(table.signalKind, SIGNAL_KINDS)),
    check("tenant_application_signals_outcome_known", oneOf(table.outcome, OUTCOMES)),
    // Each kind speaks its own vocabulary. Without this, `outcome_known` alone would accept a
    // register lookup that says `corporate` or a domain classification that says `match`: values
    // the database knows, in a pairing no policy can read.
    check(
      "tenant_application_signals_outcome_matches_kind",
      sql`(${table.signalKind} = 'email_domain' and ${oneOf(table.outcome, EMAIL_DOMAIN_OUTCOMES)}) or (${table.signalKind} <> 'email_domain' and ${oneOf(table.outcome, LOOKUP_OUTCOMES)})`,
    ),
    // A mapping, not a scalar and not an array: `payload.<field>` is how a policy reads this, and
    // against anything else that lookup never resolves rather than failing loudly.
    check(
      "tenant_application_signals_payload_is_object",
      sql`jsonb_typeof(${table.payload}) = 'object'`,
    ),
    safeText("tenant_application_signals_source_shape", table.source, 128),
    // `collector:version`. Pinned so that `source` stays parseable and a collector upgrade is
    // visible in the record rather than hidden inside free text.
    check(
      "tenant_application_signals_source_format",
      sql`${table.source} ~ '^[a-z][a-z0-9_]*:v[0-9]+$'`,
    ),
    // A reading that expired before it was taken could never be used and means the collector's
    // clock or lifetime is wrong, which is worth refusing rather than storing.
    check(
      "tenant_application_signals_expires_after_collected",
      sql`${table.expiresAt} > ${table.collectedAt}`,
    ),
    // The supersede chain is read in the order of its own timestamps, so a reading marked replaced
    // before it was collected would make that order a lie. `>=`, because a reading collected and
    // replaced inside one millisecond is legal.
    check(
      "tenant_application_signals_superseded_after_collected",
      sql`${table.supersededAt} is null or ${table.supersededAt} >= ${table.collectedAt}`,
    ),
    msPrecision("tenant_application_signals_collected_at_ms", table.collectedAt),
    msPrecision("tenant_application_signals_expires_at_ms", table.expiresAt),
    msPrecision("tenant_application_signals_superseded_at_ms", table.supersededAt),
  ],
);

export type TenantApplicationSignalRow = typeof tenantApplicationSignals.$inferSelect;
export type NewTenantApplicationSignalRow = typeof tenantApplicationSignals.$inferInsert;
