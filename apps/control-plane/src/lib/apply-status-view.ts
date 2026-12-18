import { trustedOrigin } from "./invite-view";

/**
 * What the public status page says, as a function of the one application row it read.
 *
 * Pure and free of any server import, like `apply-view.ts`: the submit form is a client component
 * that builds the status link with `statusLinkFor`, and `client-graph.test.ts` fails the gate the
 * moment a path from it reaches a server package.
 *
 * Three sentences differ from the approved artboard on purpose, because the artboard was true for
 * only some of the rows it would be shown for:
 *  - "Under review" said a signal had not cleared and a reviewer was looking. A collecting
 *    application is often not screened yet (the orchestrator runs when a reviewer asks for it), and
 *    the status role cannot read signals to tell the two apart, so the sentence says what happens
 *    next instead;
 *  - "Approved" said the policy cleared every signal. A reviewer approves too (`manual_approve`),
 *    so the decider is named from the outcome;
 *  - "Not approved" blamed a sanctions screening. A reviewer declines too (`manual_decline`), and
 *    the sanctions sentence is said only when the policy declined.
 */

/** The eight columns `evorra_status` may read, as the page receives them. */
export type StatusRow = Readonly<{
  id: string;
  state: string;
  decisionOutcome: string | null;
  provisionedWorkspaceId: string | null;
  requestedWorkspaceSlug: string;
  orgLegalName: string;
  createdAt: Date | null;
  decidedAt: Date | null;
}>;

/** Who decided: the outcome names it, `auto_*` the policy and `manual_*` a reviewer. */
export type DecidedBy = "policy" | "reviewer";

type Decided = Readonly<{
  by: DecidedBy;
  organization: string;
  reference: string;
  /** ISO 8601, for `utcInstant`. */
  decidedAt: string;
}>;

export type StatusView =
  | Readonly<{ kind: "under_review"; organization: string; reference: string }>
  | (Decided & Readonly<{ kind: "approved_provisioning"; slug: string }>)
  | (Decided & Readonly<{ kind: "approved_ready"; slug: string }>)
  | (Decided & Readonly<{ kind: "not_approved" }>)
  /** Archived. Rendered exactly as `invalid`: the page reveals no more for a closed one. */
  | Readonly<{ kind: "closed" }>
  /** Forged, minted for something else, malformed, or naming no row. */
  | Readonly<{ kind: "invalid" }>
  /** The register did not answer. Not `invalid`: the link may be fine. */
  | Readonly<{ kind: "unavailable" }>;

export type StatusKind = StatusView["kind"];

const INVALID: StatusView = Object.freeze({ kind: "invalid" });
const CLOSED: StatusView = Object.freeze({ kind: "closed" });
export const UNAVAILABLE_VIEW: StatusView = Object.freeze({ kind: "unavailable" });
export const INVALID_VIEW: StatusView = INVALID;

const APPROVALS: Readonly<Record<string, DecidedBy>> = Object.freeze({
  auto_approve: "policy",
  manual_approve: "reviewer",
});
const DECLINES: Readonly<Record<string, DecidedBy>> = Object.freeze({
  auto_decline: "policy",
  manual_decline: "reviewer",
});

function own(
  table: Readonly<Record<string, DecidedBy>>,
  key: string | null,
): DecidedBy | undefined {
  return key !== null && Object.hasOwn(table, key) ? table[key] : undefined;
}

function decidedOf(row: StatusRow, by: DecidedBy): Decided | undefined {
  if (row.decidedAt === null || Number.isNaN(row.decidedAt.getTime())) {
    return undefined;
  }
  return {
    by,
    organization: row.orgLegalName,
    reference: row.id,
    decidedAt: row.decidedAt.toISOString(),
  };
}

/**
 * The row as a status. Anything the register's CHECKs say cannot happen (a decided row without its
 * outcome, a provisioned one without its workspace) is `invalid` rather than a guess: the page
 * prefers to say nothing over saying something a row does not support.
 */
export function statusView(row: StatusRow | undefined): StatusView {
  if (row === undefined) {
    return INVALID;
  }
  switch (row.state) {
    case "submitted":
    case "collecting":
      return Object.freeze({
        kind: "under_review",
        organization: row.orgLegalName,
        reference: row.id,
      });
    case "decided": {
      const approvedBy = own(APPROVALS, row.decisionOutcome);
      const declinedBy = own(DECLINES, row.decisionOutcome);
      const by = approvedBy ?? declinedBy;
      const decided = by === undefined ? undefined : decidedOf(row, by);
      if (decided === undefined) {
        return INVALID;
      }
      if (declinedBy !== undefined) {
        return Object.freeze({ ...decided, kind: "not_approved" });
      }
      if (row.provisionedWorkspaceId !== null) {
        return INVALID;
      }
      return Object.freeze({
        ...decided,
        kind: "approved_provisioning",
        slug: row.requestedWorkspaceSlug,
      });
    }
    case "provisioned": {
      const by = own(APPROVALS, row.decisionOutcome);
      const decided = by === undefined ? undefined : decidedOf(row, by);
      if (decided === undefined || row.provisionedWorkspaceId === null) {
        return INVALID;
      }
      return Object.freeze({
        ...decided,
        kind: "approved_ready",
        slug: row.provisionedWorkspaceId,
      });
    }
    case "archived":
      return CLOSED;
    default:
      return INVALID;
  }
}

/** The badge in front of each heading. `closed`, `invalid` and `unavailable` carry none. */
export const STATUS_BADGE = Object.freeze({
  under_review: Object.freeze({ label: "Under review", tone: "info" }),
  approved_provisioning: Object.freeze({ label: "Approved", tone: "ok" }),
  approved_ready: Object.freeze({ label: "Approved", tone: "ok" }),
  not_approved: Object.freeze({ label: "Not approved", tone: "err" }),
} as const);

export const STATUS_HEADING: Readonly<Record<StatusKind, string>> = Object.freeze({
  under_review: "Under review",
  approved_provisioning: "Approved, setting up",
  approved_ready: "Your workspace is ready",
  not_approved: "Not approved",
  closed: "This link does not open an application",
  invalid: "This link does not open an application",
  unavailable: "Status unavailable",
});

export const UNDER_REVIEW_BODY =
  "Your application is in the review queue. It is screened against the bank register, the sanctions list and its contact domain, then either approved by the policy or looked at by a reviewer. No action is needed from you. Check back here.";

/** Who approved, as the subject of a sentence. */
export const APPROVER: Readonly<Record<DecidedBy, string>> = Object.freeze({
  policy: "The policy",
  reviewer: "A reviewer",
});

/** "<approver> cleared your application. Your workspace at <slug> is being provisioned now." */
export const PROVISIONING_LEAD: Readonly<Record<DecidedBy, string>> = Object.freeze({
  policy: "The policy cleared your application.",
  reviewer: "A reviewer approved your application.",
});
export const PROVISIONING_TAIL = "is being provisioned now.";

/** "<approver> approved <organization> and provisioned …" */
export const READY_TAIL =
  "and provisioned an isolated tenant workspace at the address you asked for. The next step seats your first operator.";

export const INVITATION_NOTE =
  "You will receive a separate one-time invitation to set the first operator's password and authenticator. evorra issues no password on this page.";

export const NOT_APPROVED_BODY: Readonly<Record<DecidedBy, string>> = Object.freeze({
  policy:
    "A sanctions screening stopped this application automatically. If you believe this is a mistake, contact the platform operator directly.",
  reviewer:
    "A reviewer did not approve this application. If you believe this is a mistake, contact the platform operator directly.",
});

export const INVALID_BODY =
  "The token is invalid, or the application it named was closed. One page, one application: nothing else is revealed.";

export const UNAVAILABLE_BODY = "The register did not answer. Try this link again later.";

export const SIGNED_LINK_NOTE =
  "Reached by a signed link. Bookmark it: refreshing keeps working, sharing it shows only this one status.";

/** The workspace address the applicant asked for, as `/apply` writes it in front of the slug. */
export function workspaceAddress(slug: string): string {
  return `evorra.dev/${slug}`;
}

/** The left panel. */
export const PANEL_COPY = Object.freeze({
  label: "Application status",
  title: "Where your application stands",
  lead: "This page is yours alone. The link you saved carries a signed token, so no one can reach another company's application by guessing.",
  progress: "Progress",
  footnote: "Every decision, approval or refusal, is written to an append-only register.",
});

export type StepStatus = "done" | "current" | "refused" | "pending";

export type ProgressStep = Readonly<{ title: string; body: string; status: StepStatus }>;

/** Read out after each step, since the circle that shows it is decoration. */
export const STEP_STATUS_LABEL: Readonly<Record<StepStatus, string>> = Object.freeze({
  done: "done",
  current: "where it stands",
  refused: "not approved",
  pending: "not yet",
});

function step(title: string, body: string, status: StepStatus): ProgressStep {
  return Object.freeze({ title, body, status });
}

const RECEIVED = step("Received", "Your application entered the register.", "done");
const SCREENED = step("Screened", "Bank register, sanctions and contact domain checked.", "done");
const APPROVED_BODY: Readonly<Record<DecidedBy, string>> = Object.freeze({
  policy: "The policy cleared every signal.",
  reviewer: "A reviewer approved it.",
});
const REFUSED_BODY: Readonly<Record<DecidedBy, string>> = Object.freeze({
  policy: "A sanctions screening stopped it.",
  reviewer: "A reviewer did not approve it.",
});

/**
 * The four steps of the panel for one status, or none: a page that opened no application has no
 * progress to show, and drawing an empty one would suggest it had.
 */
export function progressSteps(view: StatusView): readonly ProgressStep[] {
  switch (view.kind) {
    case "under_review":
      return Object.freeze([
        RECEIVED,
        step("Screened", "Bank register, sanctions and contact domain.", "current"),
        step("Approved", "The policy, or a reviewer, decides.", "pending"),
        step("Workspace live", "Provisioned after an approval.", "pending"),
      ]);
    case "approved_provisioning":
      return Object.freeze([
        RECEIVED,
        SCREENED,
        step("Approved", APPROVED_BODY[view.by], "done"),
        step("Workspace live", "Your tenant workspace is being provisioned.", "current"),
      ]);
    case "approved_ready":
      return Object.freeze([
        RECEIVED,
        SCREENED,
        step("Approved", APPROVED_BODY[view.by], "done"),
        step("Workspace live", "Your tenant workspace is provisioned.", "current"),
      ]);
    case "not_approved":
      return Object.freeze([
        RECEIVED,
        SCREENED,
        step("Approved", REFUSED_BODY[view.by], "refused"),
        step("Workspace live", "No workspace is provisioned.", "pending"),
      ]);
    case "closed":
    case "invalid":
    case "unavailable":
      return Object.freeze([]);
  }
}

/** The envelope's shape: two base64url segments, within the length `openEnvelope` accepts. */
const TOKEN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u;
const MAX_TOKEN_LENGTH = 1024;

/** Where a status link points, relative to the console. */
export function statusPath(token: string): string {
  return `/apply/status/${token}`;
}

/**
 * The link the submit screen shows. A trusted origin in front of it, or the path alone when the
 * header it came from is not one: the applicant bookmarks what they copy.
 */
export function statusLinkFor(origin: unknown, token: unknown): string | undefined {
  if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH || !TOKEN.test(token)) {
    return undefined;
  }
  const trusted = trustedOrigin(origin);
  return trusted === undefined ? statusPath(token) : `${trusted}${statusPath(token)}`;
}

/** The cosmos block on the submit screen that hands the link over. */
export const HANDOFF_COPY = Object.freeze({
  label: "Shown once",
  title: "Save your status link",
  body: "evorra sends no email in the bank's air-gapped network, so this signed link is how you check the decision. Refreshing it keeps working until the decision is made and after. Bookmark it.",
  missing: "Status link unavailable on this deployment. Keep the reference.",
});
