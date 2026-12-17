import type { Database, DatabaseTransaction } from "@mcpshield/db";
import type { PolicyEngine } from "@mcpshield/policy-engine";

/**
 * The contract of an admission signal collector.
 *
 * A collector takes one claim an applicant organisation made about itself, checks it against one
 * source, and records the reading in `tenant_application_signals` as a row an admission policy can
 * later read as attributes. It decides nothing: `match` means the claim was found in the source and
 * `no_match` means it was not, and which of those two may become a workspace is a question for a
 * policy, not for the code that does the looking up.
 *
 * Three properties hold for every collector here, and all three are why the shape below looks the
 * way it does.
 *
 * The transaction is the caller's. `collect` receives a `DatabaseTransaction` and never commits,
 * never rolls back and never opens one of its own: an orchestrator runs several collectors for one
 * application, and a reading that committed on its own would leave the application half-screened if
 * a later collector failed. Refusals are returned, not thrown, for the same reason — a caller that
 * wants the whole screening to fail can abort its own transaction, and a caller that wants to
 * record the other signals anyway can carry on.
 *
 * The result is a closed set of codes carrying no text. `DrizzleQueryError` puts the statement and
 * its bound parameters in its message, and the driver's `detail` puts the offending row in its own,
 * so a refusal that forwarded any of that would hand the applicant's data to whatever reads the
 * result. `unavailable` is deliberately the same answer for a database that is down and for a
 * collector whose own configuration is broken: both mean no reading was taken, and neither is
 * something the caller can act on differently.
 *
 * Clock and id are injected. A collector writes two timestamps and one identifier that a decision
 * is later reconstructed from, so a test must be able to state all three and get the same row
 * twice. There is no default for `signalTtlMs`: `expires_at` has no database default either (see
 * the column's own doc comment), because a stale screening accepted as fresh is a false approval
 * and the lifetime differs per source. The caller states it.
 */

/** A reading of the Kazakh second-tier bank registry for one application. */
export type CollectKzBvuRegistryInput = Readonly<{
  /** `tenant_applications.id`, which must match `^app_[A-Za-z0-9_-]{22}$`. */
  applicationId: string;
  /**
   * The BIN the applicant stated about itself — twelve digits, the business identification number
   * Kazakhstan assigns to a legal entity. It is not a secret and not personal data: it is the
   * public key of the state register, printed on invoices and company letterheads.
   */
  bin: string;
}>;

export type CollectKzBvuRegistryOk = Readonly<{
  ok: true;
  /** `tenant_application_signals.id`, matching `^sig_[A-Za-z0-9_-]{22}$`. */
  signalId: string;
  outcome: "match" | "no_match";
  /** The registry's legal name for the matched bank; `null` on `no_match`. */
  bankName: string | null;
  collectedAt: Date;
  expiresAt: Date;
}>;

export type CollectKzBvuRegistryRefusalCode =
  | "invalid_input"
  | "application_not_found"
  | "application_not_collecting"
  | "already_active"
  | "unavailable";

export type CollectKzBvuRegistryRefused = Readonly<{
  ok: false;
  code: CollectKzBvuRegistryRefusalCode;
}>;

export type CollectKzBvuRegistryResult = CollectKzBvuRegistryOk | CollectKzBvuRegistryRefused;

export type Clock = () => Date;

/** Returns a fresh `sig_` + 22 base64url characters. Injected so a test can state the id. */
export type IdSource = () => string;

export type CollectorConfig = Readonly<{
  clock: Clock;
  idSource: IdSource;
  /**
   * How long the reading stays usable, measured from `collectedAt`. No default here on purpose: a
   * lifetime chosen by the library would be a lifetime nobody decided.
   */
  signalTtlMs: number;
}>;

export type KzBvuRegistryCollector = Readonly<{
  collect(
    tx: DatabaseTransaction,
    input: CollectKzBvuRegistryInput,
  ): Promise<CollectKzBvuRegistryResult>;
}>;

/** A screening of one application's legal name against the OFAC Specially Designated Nationals list. */
export type CollectOfacSdnInput = Readonly<{
  /** `tenant_applications.id`, which must match `^app_[A-Za-z0-9_-]{22}$`. */
  applicationId: string;
  /**
   * The legal name to screen. Usually `tenant_applications.org_legal_name`, and the collector does
   * not assume that source: an orchestrator may screen a trading name or a former name against the
   * same list, and the reading is about the name it was given. 1..256 characters, the parent
   * column's own bound, and it must not normalise away to nothing.
   */
  legalName: string;
}>;

/**
 * One entry of the Treasury's SDN list, reduced to what a decision needs.
 *
 * Everything here is published by OFAC. What is deliberately absent is everything else it publishes
 * about a listing — address, date of birth, place of birth, passport and tax identifiers — because
 * none of it changes the answer to "is this name on the list", and a signal payload is read by
 * people who have no reason to see it.
 */
export type SdnEntry = Readonly<{
  /** The Treasury's own unique identifier for the listing, digits. Unique within the list. */
  sdnUid: string;
  /** The primary name exactly as the Treasury list states it. */
  primaryName: string;
  /** The listing's strong aliases, in the list's own spelling. Empty when none was confirmed. */
  aliases: readonly string[];
  /** The Treasury list's own split between a person and an organisation. */
  entityType: "individual" | "entity";
  /** The sanctions programs the listing falls under, such as `RUSSIA-EO14024`. Never empty. */
  programs: readonly string[];
  /** ISO 3166-1 alpha-2 where the list states a country, otherwise `null`. */
  country: string | null;
}>;

export type CollectOfacSdnOk = Readonly<{
  ok: true;
  /** `tenant_application_signals.id`, matching `^sig_[A-Za-z0-9_-]{22}$`. */
  signalId: string;
  outcome: "match" | "no_match";
  /**
   * The matched listing on `match`, `null` on `no_match`. It is the frozen entry out of the
   * snapshot, so a caller cannot rename a listing in place and change what a past reading appears
   * to have said.
   */
  sdnEntry: SdnEntry | null;
  collectedAt: Date;
  expiresAt: Date;
}>;

export type CollectOfacSdnRefusalCode =
  | "invalid_input"
  | "application_not_found"
  | "application_not_collecting"
  | "already_active"
  | "unavailable";

export type CollectOfacSdnRefused = Readonly<{
  ok: false;
  code: CollectOfacSdnRefusalCode;
}>;

export type CollectOfacSdnResult = CollectOfacSdnOk | CollectOfacSdnRefused;

export type OfacSdnCollector = Readonly<{
  collect(tx: DatabaseTransaction, input: CollectOfacSdnInput): Promise<CollectOfacSdnResult>;
}>;

/** A classification of the applicant's contact domain against the pinned lists. */
export type CollectEmailDomainInput = Readonly<{
  /** `tenant_applications.id`, which must match `^app_[A-Za-z0-9_-]{22}$`. */
  applicationId: string;
  /**
   * The contact address the applicant stated, usually `tenant_applications.applicant_sub`. Only the
   * part after its last `@` is read. 1..256 characters, the parent column's bound; an address with
   * no `@`, an empty domain or whitespace in the domain is refused, not classified.
   */
  applicantSub: string;
}>;

/**
 * `corporate` is "on neither list": the absence of a finding, not evidence that the applicant owns
 * the domain. See `email-domain-data.ts`.
 */
export type EmailDomainOutcome = "corporate" | "free_webmail" | "disposable";

export type CollectEmailDomainOk = Readonly<{
  ok: true;
  /** `tenant_application_signals.id`, matching `^sig_[A-Za-z0-9_-]{22}$`. */
  signalId: string;
  outcome: EmailDomainOutcome;
  /** The domain that was looked up: lower case and NFC, exactly as the payload records it. */
  screenedDomain: string;
  collectedAt: Date;
  expiresAt: Date;
}>;

export type CollectEmailDomainRefusalCode =
  | "invalid_input"
  | "application_not_found"
  | "application_not_collecting"
  | "already_active"
  | "unavailable";

export type CollectEmailDomainRefused = Readonly<{
  ok: false;
  code: CollectEmailDomainRefusalCode;
}>;

export type CollectEmailDomainResult = CollectEmailDomainOk | CollectEmailDomainRefused;

export type EmailDomainCollector = Readonly<{
  collect(
    tx: DatabaseTransaction,
    input: CollectEmailDomainInput,
  ): Promise<CollectEmailDomainResult>;
}>;

/**
 * The admission orchestrator: one call, one application, one decision or none.
 *
 * It runs the three collectors inside one serializable transaction, hands their outcomes to the
 * admission PDP, and moves the application to `decided` only when the PDP allowed it or the
 * sanctions screening found a positive match. Everything else leaves the application `collecting`
 * for an operator: an automatic refusal needs positive evidence, and neither "not in the bank
 * register" nor "a contact address at a free or throwaway provider" is evidence of anything wrong.
 */
export type OrchestratorConfig = Readonly<{
  clock: Clock;
  /** Mints the `sig_` id of every reading any collector records in a run. */
  idSource: IdSource;
  /** Applied to every collector; a lifetime per kind is separate work. */
  signalTtlMs: number;
  /** An engine already awaited. Pure and synchronous: the orchestrator never waits on it. */
  policyEngine: PolicyEngine;
  /** `AdmissionAuthzRequest.resource.id` and the platform's `deploymentId`. One per deployment. */
  platformId: string;
  /** The admission policy set, by id. In the MVP, `{ "admission-example": ADMISSION_EXAMPLE_POLICY }`. */
  policies: Readonly<Record<string, string>>;
}>;

export type OrchestrateInput = Readonly<{
  /** `tenant_applications.id`, which must match `^app_[A-Za-z0-9_-]{22}$`. */
  applicationId: string;
}>;

export type SignalSummary = Readonly<{
  kind: "kz_bvu_registry" | "ofac_sdn" | "email_domain";
  outcome: "match" | "no_match" | "inconclusive" | "error" | EmailDomainOutcome | "not_collected";
  /** `null` exactly when `outcome` is `not_collected`. */
  signalId: string | null;
}>;

export type OrchestrateDecided = Readonly<{
  kind: "decided";
  applicationId: string;
  outcome: "auto_approve" | "auto_decline";
  decidedAt: Date;
  /** The sorted policy ids the PDP named. Empty on a deny no policy matched. */
  pdpReasons: readonly string[];
  signals: readonly SignalSummary[];
}>;

export type OrchestrateDeferred = Readonly<{
  kind: "deferred";
  applicationId: string;
  reason: "incomplete_signals" | "collector_unavailable" | "pdp_error" | "non_kz_identifier";
  signals: readonly SignalSummary[];
}>;

export type OrchestrateRefused = Readonly<{
  kind: "refused";
  code: "invalid_input" | "application_not_found" | "application_not_collecting" | "unavailable";
}>;

export type OrchestrateResult = OrchestrateDecided | OrchestrateDeferred | OrchestrateRefused;

export type AdmissionOrchestrator = Readonly<{
  /** Opens its own transaction on `db`. Never throws. */
  orchestrate(db: Database, input: OrchestrateInput): Promise<OrchestrateResult>;
}>;
