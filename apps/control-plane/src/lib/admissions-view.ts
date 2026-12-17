import type {
  AdmissionAuthzRequest,
  AdmissionOutcome,
  AuthzDecision,
} from "@mcpshield/policy-engine";
import type { StatusTone } from "@mcpshield/ui/components/status-pill";

import type { AutoProvisionRefusal } from "./admission-provisioning";

/**
 * The view model of the admissions screen: what one row of the tenant application register, and
 * the signals recorded about it, look like on a page.
 *
 * Pure and without a runtime import, because the action buttons are a client component and read
 * their phrases from here; `client-graph.test.ts` fails the gate if a browser path reaches a server
 * package. The policy-engine and provisioning imports are types and are erased by the compiler.
 */

export const ADMISSION_STATES = [
  "submitted",
  "collecting",
  "decided",
  "provisioned",
  "archived",
] as const;
export type AdmissionState = (typeof ADMISSION_STATES)[number];

export const DECISION_OUTCOMES = [
  "auto_approve",
  "auto_decline",
  "manual_approve",
  "manual_decline",
] as const;
export type DecisionOutcome = (typeof DECISION_OUTCOMES)[number];

export const SIGNAL_KINDS = ["kz_bvu_registry", "ofac_sdn", "email_domain"] as const;
export type SignalKind = (typeof SIGNAL_KINDS)[number];

/** The queue's four chips, in the order the screen draws them. */
export const ADMISSION_FILTERS = ["all", "deferred", "collecting", "approved"] as const;
export type AdmissionFilter = (typeof ADMISSION_FILTERS)[number];

export const FILTER_LABEL: Readonly<Record<AdmissionFilter, string>> = Object.freeze({
  all: "All",
  deferred: "Deferred",
  collecting: "Collecting",
  approved: "Approved",
});

export const ADMISSION_TABS = ["overview", "signals", "pdp", "actions", "audit"] as const;
export type AdmissionTab = (typeof ADMISSION_TABS)[number];

export const TAB_LABEL: Readonly<Record<AdmissionTab, string>> = Object.freeze({
  overview: "Overview",
  signals: "Signals",
  pdp: "PDP",
  actions: "Actions",
  audit: "Audit",
});

/** The PDP tab first: the question an operator opens an application with is "why is it here". */
export const DEFAULT_TAB: AdmissionTab = "pdp";

/** One row of the queue, as the register stores it plus a count of its live signals. */
export type AdmissionSummaryRow = {
  readonly id: string;
  readonly applicantSub: string;
  readonly orgLegalName: string;
  readonly orgIdentifierType: string;
  readonly orgIdentifierValue: string;
  readonly state: string;
  readonly decisionOutcome: string | null;
  /** NULL never in practice (the column has a default); typed as the schema types it. */
  readonly createdAt: Date | null;
  /** Signals not superseded, fresh or not: whether the orchestrator has run on this one. */
  readonly liveSignals: number;
};

/** One application in full. */
export type AdmissionRow = {
  readonly id: string;
  readonly applicantSub: string;
  readonly orgLegalName: string;
  readonly orgCountry: string;
  readonly orgIdentifierType: string;
  readonly orgIdentifierValue: string;
  readonly requestedWorkspaceSlug: string;
  readonly state: string;
  readonly decisionOutcome: string | null;
  readonly decidedAt: Date | null;
  readonly provisionedWorkspaceId: string | null;
  readonly createdAt: Date | null;
  readonly expiresAt: Date;
};

export type SignalRow = {
  readonly id: string;
  readonly signalKind: string;
  readonly outcome: string;
  readonly payload: unknown;
  readonly source: string;
  readonly collectedAt: Date | null;
  readonly expiresAt: Date;
  readonly supersededAt: Date | null;
};

export type QueueStatus = "deferred" | "collecting" | DecisionOutcome | "provisioned" | "archived";

export const STATUS_LABEL: Readonly<Record<QueueStatus, string>> = Object.freeze({
  deferred: "Deferred",
  collecting: "Collecting",
  auto_approve: "Auto-approved",
  auto_decline: "Auto-declined",
  manual_approve: "Approved by hand",
  manual_decline: "Declined by hand",
  provisioned: "Provisioned",
  archived: "Archived",
});

export const STATUS_TONE: Readonly<Record<QueueStatus, StatusTone>> = Object.freeze({
  deferred: "warn",
  collecting: "neutral",
  auto_approve: "ok",
  auto_decline: "err",
  manual_approve: "ok",
  manual_decline: "err",
  provisioned: "accent",
  archived: "neutral",
});

function isDecisionOutcome(value: unknown): value is DecisionOutcome {
  return (DECISION_OUTCOMES as readonly unknown[]).includes(value);
}

/**
 * Where an application stands, in the words the queue uses.
 *
 * `deferred` is not a state of the register: it is `collecting` after the orchestrator ran and
 * handed the application to a person. The register tells the two apart only by whether readings
 * exist, so that is the test. A decided row whose outcome is not one of the four is `undefined`:
 * the CHECK forbids it, and a screen that guessed would be inventing a decision.
 */
export function queueStatus(row: {
  readonly state: string;
  readonly decisionOutcome: string | null;
  readonly liveSignals: number;
}): QueueStatus | undefined {
  switch (row.state) {
    case "submitted":
    case "collecting":
      return row.liveSignals > 0 ? "deferred" : "collecting";
    case "decided":
      return isDecisionOutcome(row.decisionOutcome) ? row.decisionOutcome : undefined;
    case "provisioned":
      return "provisioned";
    case "archived":
      return "archived";
    default:
      return undefined;
  }
}

/** Undecided and still waiting: the only applications a person can decide on this screen. */
export function isOpen(state: string): boolean {
  return state === "collecting";
}

/**
 * Where the pipeline button is offered: an open application, and one the policy approved that has
 * no workspace yet. The second is a run whose provisioning did not land — a crash between the
 * decision and the workspace, or a slug somebody else holds — and pressing again finishes it. A
 * person's approval is not offered here: its workspace is theirs to provision.
 */
export function mayRunPipeline(row: {
  readonly state: string;
  readonly decisionOutcome: string | null;
}): boolean {
  return isOpen(row.state) || (row.state === "decided" && row.decisionOutcome === "auto_approve");
}

export function parseFilter(value: unknown): AdmissionFilter {
  return (ADMISSION_FILTERS as readonly unknown[]).includes(value)
    ? (value as AdmissionFilter)
    : "all";
}

export function parseTab(value: unknown): AdmissionTab {
  return (ADMISSION_TABS as readonly unknown[]).includes(value)
    ? (value as AdmissionTab)
    : DEFAULT_TAB;
}

const APPLICATION_ID = /^app_[A-Za-z0-9_-]{22}$/;

/** A query-string value is the visitor's text; anything that is not an id is no selection. */
export function parseApplicationId(value: unknown): string | undefined {
  return typeof value === "string" && APPLICATION_ID.test(value) ? value : undefined;
}

/** Printable text the search box may carry into a query; anything else is no search. */
const SEARCH = /^[\p{L}\p{N} @._+-]{1,64}$/u;

export function parseSearch(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return SEARCH.test(trimmed) ? trimmed : undefined;
}

/** "12m", "3h", "5d": an age in the largest unit that is at least one. */
export function ageText(from: Date | null, now: number): string {
  if (from === null) return "n/a";
  const ms = Math.max(0, now - from.getTime());
  const minutes = Math.floor(ms / 60_000);
  if (minutes < 60) return `${String(minutes)}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${String(hours)}h`;
  return `${String(Math.floor(hours / 24))}d`;
}

export const SIGNAL_KIND_LABEL: Readonly<Record<SignalKind, string>> = Object.freeze({
  kz_bvu_registry: "KZ second-tier bank register",
  ofac_sdn: "OFAC SDN list",
  email_domain: "Contact email domain",
});

export function signalKindLabel(kind: string): string {
  return (SIGNAL_KINDS as readonly string[]).includes(kind)
    ? SIGNAL_KIND_LABEL[kind as SignalKind]
    : kind;
}

/**
 * The tone of a reading's outcome. The contact-domain classifications read on their own scale: a
 * corporate domain is the one that lets the policy approve, a free provider is worth a look, and a
 * throwaway inbox is a warning. None of them is `err`, because none of them can refuse an
 * application; only a sanctions match does, and even that reads `info` here.
 */
export function signalTone(outcome: string): StatusTone {
  switch (outcome) {
    case "match":
      return "info";
    case "no_match":
      return "neutral";
    case "corporate":
      return "ok";
    case "free_webmail":
      return "info";
    case "disposable":
      return "warn";
    case "inconclusive":
    case "error":
      return "warn";
    default:
      return "neutral";
  }
}

/** A reading still usable for a decision: not superseded and not yet expired. */
export function isFresh(signal: SignalRow, now: number): boolean {
  return signal.supersededAt === null && signal.expiresAt.getTime() > now;
}

const READING_OUTCOMES: readonly AdmissionOutcome[] = [
  "match",
  "no_match",
  "inconclusive",
  "error",
  "corporate",
  "free_webmail",
  "disposable",
];

function readingOutcome(value: string): AdmissionOutcome {
  return (READING_OUTCOMES as readonly string[]).includes(value)
    ? (value as AdmissionOutcome)
    : "unknown";
}

export type EntityAttrs = {
  readonly bin: string;
  readonly country: string;
  readonly kzBvuOutcome: AdmissionOutcome;
  readonly ofacOutcome: AdmissionOutcome;
  readonly emailDomainOutcome: AdmissionOutcome;
};

/**
 * The attributes the orchestrator hands the PDP, rebuilt from the register: the BIN and country of
 * the application, and the outcome of the fresh reading of each of the three kinds.
 *
 * `undefined` when any kind has no fresh reading — including an application decided before the
 * contact-domain collector existed, which has two readings and not three. The orchestrator never asks the PDP with a
 * reading missing (it defers as `collector_unavailable`), so this screen must not either: a
 * decision over a gap would be one nobody could have made.
 */
export function entityAttrsOf(
  application: Pick<AdmissionRow, "orgIdentifierValue" | "orgCountry">,
  signals: readonly SignalRow[],
  now: number,
): EntityAttrs | undefined {
  const fresh = (kind: SignalKind) =>
    signals
      .filter((signal) => signal.signalKind === kind && isFresh(signal, now))
      .sort((a, b) => (b.collectedAt?.getTime() ?? 0) - (a.collectedAt?.getTime() ?? 0))[0];
  const kz = fresh("kz_bvu_registry");
  const ofac = fresh("ofac_sdn");
  const emailDomain = fresh("email_domain");
  if (kz === undefined || ofac === undefined || emailDomain === undefined) return undefined;
  return Object.freeze({
    bin: application.orgIdentifierValue,
    country: application.orgCountry,
    kzBvuOutcome: readingOutcome(kz.outcome),
    ofacOutcome: readingOutcome(ofac.outcome),
    emailDomainOutcome: readingOutcome(emailDomain.outcome),
  });
}

export type Routing =
  | { readonly kind: "decided"; readonly outcome: "auto_approve" | "auto_decline" }
  | { readonly kind: "deferred"; readonly reason: "incomplete_signals" | "pdp_error" };

/**
 * Where the orchestrator sends a PDP answer. A copy of `mapPdpToOutcome` in
 * `@mcpshield/admission`, which that package does not export and this step may not edit; the
 * outcome table in `admissions-view.test.ts` pins the two together on the real Cedar engine.
 */
export function routingOf(decision: AuthzDecision, ofacOutcome: AdmissionOutcome): Routing {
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

export const ROUTING_TEXT: Readonly<Record<string, string>> = Object.freeze({
  auto_approve:
    "Approved automatically: the policy allowed it, error-free, and named the rule that did.",
  auto_decline:
    "Declined automatically: the sanctions screening found a match, which is positive evidence.",
  incomplete_signals:
    "Sent to a person: the policy did not allow it, and nothing on record is positive evidence " +
    "against it. A BIN the bank register does not know is not a reason to refuse, and neither is " +
    "a contact address at a free or throwaway mail provider.",
  pdp_error:
    "Sent to a person: the policy engine did not give an answer this screen can trust " +
    "(an error, or an allow that names no rule).",
});

export function routingText(routing: Routing): string {
  return ROUTING_TEXT[routing.kind === "decided" ? routing.outcome : routing.reason] ?? "";
}

export const ROUTING_LABEL: Readonly<Record<string, string>> = Object.freeze({
  auto_approve: "would auto-approve",
  auto_decline: "would auto-decline",
  incomplete_signals: "incomplete signals",
  pdp_error: "PDP error",
});

/** The JSON a signal recorded, indented, and cut so one odd payload cannot take over the page. */
export function payloadText(payload: unknown): string {
  let text: string;
  try {
    text = payload === undefined ? "null" : JSON.stringify(payload, null, 2);
  } catch {
    return "(unreadable)";
  }
  return text.length > PAYLOAD_MAX ? `${text.slice(0, PAYLOAD_MAX)}\n…` : text;
}

const PAYLOAD_MAX = 4096;

/** Where a reading stands for a decision made now. */
export type SignalStatus = "active" | "expired" | "superseded";

export function signalStatus(signal: SignalRow, now: number): SignalStatus {
  if (signal.supersededAt !== null) return "superseded";
  return signal.expiresAt.getTime() > now ? "active" : "expired";
}

export const SIGNAL_STATUS_TONE: Readonly<Record<SignalStatus, StatusTone>> = Object.freeze({
  active: "ok",
  expired: "warn",
  superseded: "neutral",
});

/**
 * The PDP tab. `evaluated` is the engine's answer *now*, for the fresh readings on record: the
 * orchestrator stores the outcome it routed to, not the PDP's answer, so there is nothing stored to
 * show and the tab says that it asked again.
 */
export type PdpView =
  | { readonly kind: "no_signals" }
  | { readonly kind: "engine_unavailable" }
  | {
      readonly kind: "evaluated";
      readonly attrs: EntityAttrs;
      readonly request: AdmissionAuthzRequest;
      readonly decision: AuthzDecision;
      readonly routing: Routing;
    };

export type AdmissionsQuery = {
  readonly id?: string | undefined;
  readonly tab?: AdmissionTab | undefined;
  readonly filter?: AdmissionFilter | undefined;
  readonly q?: string | undefined;
};

/**
 * A link within the screen. Defaults are left out, so the address of the plain queue is the bare
 * path and a shared link carries only what was chosen.
 */
export function admissionsHref(query: AdmissionsQuery): `/admissions${string}` {
  const params = new URLSearchParams();
  if (query.filter !== undefined && query.filter !== "all") params.set("filter", query.filter);
  if (query.q !== undefined && query.q !== "") params.set("q", query.q);
  if (query.id !== undefined) params.set("id", query.id);
  if (query.tab !== undefined && query.tab !== DEFAULT_TAB) params.set("tab", query.tab);
  const text = params.toString();
  return text === "" ? "/admissions" : `/admissions?${text}`;
}

export const AUDIT_PLACEHOLDER =
  "Admission decisions are not yet written to the audit chain. This tab will show the timeline " +
  "once the admission_events type and its writer are added.";

// --- action states -------------------------------------------------------------------------------

export type RunRefusal =
  | "forbidden"
  | "invalid_input"
  | "application_not_found"
  | "application_not_collecting"
  | "unavailable";

export type RunState =
  | { readonly status: "idle" }
  | { readonly status: "decided"; readonly outcome: "auto_approve" | "auto_decline" }
  | {
      readonly status: "deferred";
      readonly reason:
        "incomplete_signals" | "collector_unavailable" | "pdp_error" | "non_kz_identifier";
    }
  | { readonly status: "refused"; readonly code: RunRefusal }
  /** The policy approved it and the workspace now exists. */
  | { readonly status: "provisioned"; readonly workspaceId: string }
  /** The policy approved it and the decision stands, but the workspace was not created. */
  | { readonly status: "unprovisioned"; readonly code: AutoProvisionRefusal };

export const RUN_REFUSAL_TEXT: Readonly<Record<RunRefusal, string>> = Object.freeze({
  forbidden: "Only an admissions reviewer can run the pipeline.",
  invalid_input: "That is not an application id.",
  application_not_found: "There is no such application.",
  application_not_collecting: "This application has already been decided.",
  unavailable: "The register did not answer. Nothing was recorded.",
});

export const RUN_DEFERRED_TEXT: Readonly<Record<string, string>> = Object.freeze({
  incomplete_signals: "Ran. Still deferred: the readings are not enough to decide automatically.",
  collector_unavailable: "Ran. A collector could not take its reading; nothing was decided.",
  pdp_error: "Ran. The policy engine gave no usable answer; nothing was decided.",
  non_kz_identifier: "Ran. Only a Kazakh BIN can be screened today; nothing was recorded.",
});

/**
 * The decision is recorded either way; these say that the workspace is what is missing, and why.
 * Read beside the button, which stays offered while the application is approved without one.
 */
export const PROVISION_FAILURE_TEXT: Readonly<Record<AutoProvisionRefusal, string>> = Object.freeze(
  {
    invalid_input:
      "Auto-approved, but the workspace was not created: that is not an application id.",
    not_found: "Auto-approved, but the workspace was not created: the application is gone.",
    not_decided:
      "Auto-approved, but the workspace was not created: the application is no longer decided.",
    not_auto_approval:
      "Auto-approved, but the workspace was not created: the decision on record is not the policy's.",
    slug_taken:
      "Auto-approved, but the workspace was not created: another workspace already holds the slug this application asked for.",
    unavailable:
      "Auto-approved, but the workspace was not created: the register did not answer. Run again to finish it.",
  },
);

export type ManualRefusal =
  | "forbidden"
  | "invalid_input"
  | "not_found"
  | "not_collecting"
  | "already_decided"
  | "unavailable";

export type ManualState =
  | { readonly status: "idle" }
  | { readonly status: "done"; readonly outcome: "manual_approve" | "manual_decline" }
  | { readonly status: "refused"; readonly code: ManualRefusal };

export const MANUAL_REFUSAL_TEXT: Readonly<Record<ManualRefusal, string>> = Object.freeze({
  forbidden: "Only an admin on the admissions reviewer list can decide by hand.",
  invalid_input: "Write a note of 1 to 1024 plain characters saying why.",
  not_found: "There is no such application.",
  not_collecting: "This application is not waiting for a decision.",
  already_decided: "Somebody decided this application already.",
  unavailable: "The register did not answer. Nothing was changed.",
});

export const IDLE_RUN: RunState = Object.freeze({ status: "idle" });
export const IDLE_MANUAL: ManualState = Object.freeze({ status: "idle" });
