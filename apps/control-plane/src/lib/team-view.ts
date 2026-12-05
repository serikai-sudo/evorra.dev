import { highestRole, ROLE_ORDER, type OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import type { AccountEventKind } from "@mcpshield/audit";
import type { StatusTone } from "@mcpshield/ui/components/status-pill";

import type { RevokeInviteResult } from "./invite-link";
import type { AccountProvider } from "./operator-accounts";
import type { OperatorsRead, OperatorSummary } from "./operators";
import type { DeactivateMemberResult } from "./team-register";

/**
 * What the team screen shows, as a function of three reads and a clock, and nothing else.
 *
 * Pure, and free of any runtime import of a server package. The two row buttons are client
 * components and take their words from here, so a runtime import of `@mcpshield/audit`, `pg`,
 * `drizzle-orm` or `node:*` would put one of those in a browser bundle — `src/client-graph.test.ts`
 * fails the gate on exactly that, naming the chain webpack does not show. `AccountEventKind` is
 * therefore a type-only import: the four keys are written out below, and the type makes a fifth
 * kind in `@mcpshield/audit` a type error here until it has words.
 */

/* ------------------------------------------------------------------ members */

/** Why a member's row offers no Deactivate button. The screen says which, in words. */
export type MemberBlock = "self" | "last_admin" | "already_inactive";

export type MemberView = {
  readonly sub: string;
  readonly displayName: string;
  readonly initials: string;
  readonly role: OperatorRoleName;
  readonly roles: readonly OperatorRoleName[];
  readonly provider: AccountProvider;
  readonly active: boolean;
  /** ISO 8601; the screen prints it with `utcInstant`. */
  readonly createdAt: string;
  readonly mayDeactivate: boolean;
  readonly blockedReason?: MemberBlock;
};

export type MembersRead = {
  readonly members: readonly MemberView[];
  /** Rows whose roles this build does not recognise, carried through from `readOperators`. */
  readonly unreadable: number;
  readonly activeAdmins: number;
};

export const MEMBER_BLOCK_TEXT: Readonly<Record<MemberBlock, string>> = {
  self: "your own account",
  last_admin: "the last admin",
  already_inactive: "already deactivated",
};

/**
 * The register's people, sorted by address.
 *
 * The loader reads them oldest first, which is the right order for a register and the wrong one
 * for a list somebody scans for a name, so the order belongs to the screen and is a function of
 * the data alone.
 *
 * `mayDeactivate` is false wherever the action would refuse, so the button is absent from the HTML
 * rather than offered and then declined. It is not a check: the action asks again, and the writer
 * counts the admins again under the chain lock.
 *
 * A row this build cannot read a role from is not counted as an admin, which can only make the
 * screen hide a button the writer would have allowed. That is the safe direction, and the writer
 * counts in SQL against the column itself, so it is never the other way round.
 */
export function teamMembers(read: OperatorsRead, viewer: string): MembersRead {
  // `sub` is the primary key, so this order is total, and `created_at` is not: it is truncated to
  // the millisecond, and two accounts born in the same one would render in whatever order the
  // database felt like. Code points, not `localeCompare`: a collation is a locale, and the order
  // of this list must not depend on the ICU build the console happens to run on.
  const sorted = [...read.operators].sort((left, right) =>
    left.sub < right.sub ? -1 : left.sub > right.sub ? 1 : 0,
  );
  const activeAdmins = sorted.filter((row) => row.active && row.roles.includes("admin")).length;
  const members = sorted.map((row) => memberView(row, viewer, activeAdmins));
  return Object.freeze({
    members: Object.freeze(members),
    unreadable: read.unreadable,
    activeAdmins,
  });
}

function memberView(row: OperatorSummary, viewer: string, activeAdmins: number): MemberView {
  const blocked = blockOf(row, viewer, activeAdmins);
  return Object.freeze({
    sub: row.sub,
    displayName: row.displayName,
    initials: row.initials,
    role: row.role,
    roles: row.roles,
    provider: row.provider,
    active: row.active,
    createdAt: row.createdAt,
    mayDeactivate: blocked === undefined,
    ...(blocked === undefined ? {} : { blockedReason: blocked }),
  });
}

function blockOf(
  row: OperatorSummary,
  viewer: string,
  activeAdmins: number,
): MemberBlock | undefined {
  if (!row.active) {
    return "already_inactive";
  }
  if (row.sub === viewer) {
    return "self";
  }
  return row.roles.includes("admin") && activeAdmins <= 1 ? "last_admin" : undefined;
}

/* -------------------------------------------------------------- invitations */

/**
 * One row of `operator_invites`, as the pending list reads it.
 *
 * `createdAt` admits null, which the database does not: the column is `NOT NULL`, but the
 * `msTimestamp` helper in `@mcpshield/db` declares its return type as plain `timestamp`, which
 * erases the `.notNull()` it applies. Rather than assert that away here, the view carries the
 * absence through and the screen prints a dash — the instant that matters to an admin is the one
 * the invitation expires at, and that column is typed as it is declared.
 */
export type PendingInviteRow = {
  readonly id: string;
  readonly sub: string;
  readonly roles: unknown;
  readonly invitedBy: string;
  readonly createdAt: Date | null;
  readonly expiresAt: Date;
};

export type InviteView = {
  readonly id: string;
  readonly sub: string;
  readonly role: OperatorRoleName;
  readonly roles: readonly OperatorRoleName[];
  readonly invitedBy: string;
  /** Absent only if the column could be null; see `PendingInviteRow`. */
  readonly createdAt?: string;
  readonly expiresAt: string;
  /** Past its window. Still listed: its address stays blocked until somebody revokes it. */
  readonly expired: boolean;
  /** "expires in 6 days", or "expired". */
  readonly window: string;
};

export type InvitesRead = {
  readonly invites: readonly InviteView[];
  readonly unreadable: number;
};

/**
 * The invitations nobody has used.
 *
 * `expired` uses the same boundary `readPendingInvite` refuses on, so a link the claim page will
 * not honour reads "expired" here rather than looking live. An expired row is shown and marked
 * rather than hidden, because the partial unique index still holds its address: hiding it would
 * leave an admin unable to re-invite somebody and unable to see why.
 */
export function teamInvites(rows: readonly PendingInviteRow[], now: number): InvitesRead {
  const invites: InviteView[] = [];
  let unreadable = 0;
  for (const row of rows) {
    const view = inviteView(row, now);
    if (view === undefined) {
      unreadable += 1;
    } else {
      invites.push(view);
    }
  }
  return Object.freeze({ invites: Object.freeze(invites), unreadable });
}

function inviteView(row: PendingInviteRow, now: number): InviteView | undefined {
  const roles = knownRoles(row.roles);
  const role = highestRole(roles);
  if (role === undefined) {
    // The column's CHECK keeps it a non-empty subset of the roles an invitation may carry, so a
    // row this cannot read holds a role this build does not know. Guessing a weaker one would be
    // the console deciding what somebody is being offered.
    return undefined;
  }
  const expiresAt = row.expiresAt.getTime();
  const expired = !Number.isFinite(expiresAt) || expiresAt <= now;
  return Object.freeze({
    id: row.id,
    sub: row.sub,
    role,
    roles,
    invitedBy: row.invitedBy,
    ...(row.createdAt === null ? {} : { createdAt: row.createdAt.toISOString() }),
    expiresAt: row.expiresAt.toISOString(),
    expired,
    window: expired ? "expired" : expiresInCopy(expiresAt - now),
  });
}

function knownRoles(roles: unknown): readonly OperatorRoleName[] {
  if (!Array.isArray(roles)) {
    return Object.freeze([]);
  }
  const known = ROLE_ORDER.filter((candidate) => roles.includes(candidate));
  return Object.freeze(known);
}

/**
 * How long is left, in the coarsest unit that still says something.
 *
 * The window is seven days by default and `MCPSHIELD_INVITE_TTL_MS` can change it, so this is
 * computed from the row rather than stated: a screen that says "48h" on a deployment configured
 * for one hour is telling an admin something untrue about an unused link.
 */
export function expiresInCopy(remainingMs: number): string {
  const minutes = Math.floor(remainingMs / 60_000);
  if (minutes < 1) {
    return "expires in under a minute";
  }
  if (minutes < 60) {
    return `expires in ${String(minutes)} min`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    return `expires in ${String(hours)} h`;
  }
  const days = Math.floor(hours / 24);
  return `expires in ${String(days)} days`;
}

/* ----------------------------------------------------------------- activity */

/** One row of `audit_events`, as the account tail reads it. */
export type AccountEventRow = {
  readonly sequenceNumber: bigint;
  readonly eventType: string;
  readonly recordedAt: Date;
  /** Already parsed from the column's text, or `undefined` when it would not parse. */
  readonly payload: unknown;
};

export type AccountEventView = {
  readonly sequenceNumber: number;
  readonly kind: AccountEventKind;
  readonly label: string;
  readonly tone: StatusTone;
  /** Whose account the entry is about. */
  readonly subject: string;
  /** Who did it. Equal to `subject` for an activation, which is the point of an activation. */
  readonly actor: string;
  /** "as operator", "reviewer → operator", or empty when the kind names nothing more. */
  readonly detail: string;
  /** ISO 8601; the screen prints it with `utcInstant`. */
  readonly at: string;
};

export type AccountActivityRead = {
  readonly events: readonly AccountEventView[];
  /** The cursor of the next page, when the register had at least a full page to give. */
  readonly nextBefore?: number;
  /** Rows of one of the four kinds whose payload this screen could not read. */
  readonly unreadable: number;
};

/**
 * The four kinds and their words. Keyed by the type `@mcpshield/audit` exports, so a fifth account
 * event there is a type error here until somebody writes its sentence; and used as the membership
 * test for a row's `event_type`, so there is one list rather than two that can disagree.
 */
export const ACCOUNT_EVENT_LABEL: Readonly<Record<AccountEventKind, string>> = {
  operator_invited: "invited",
  operator_activated: "activated",
  role_changed: "role changed",
  operator_deactivated: "deactivated",
};

export const ACCOUNT_EVENT_TONE: Readonly<Record<AccountEventKind, StatusTone>> = {
  operator_invited: "info",
  operator_activated: "ok",
  role_changed: "accent",
  operator_deactivated: "warn",
};

function accountEventKind(type: string): AccountEventKind | undefined {
  return Object.hasOwn(ACCOUNT_EVENT_LABEL, type) ? (type as AccountEventKind) : undefined;
}

/**
 * The account half of the chain, newest first.
 *
 * `nextBefore` comes from the rows the register returned, not from the rows this could read: a
 * cursor derived from the kept ones would stop paging early the moment a single payload failed to
 * parse, and the entries behind it would become unreachable rather than merely unreadable.
 */
export function accountActivity(
  rows: readonly AccountEventRow[],
  limit: number,
): AccountActivityRead {
  const events: AccountEventView[] = [];
  let unreadable = 0;
  for (const row of rows) {
    const view = accountEventView(row);
    if (view === undefined) {
      unreadable += 1;
    } else {
      events.push(view);
    }
  }
  const oldest = rows.at(-1);
  const cursor = oldest === undefined ? undefined : sequenceOf(oldest.sequenceNumber);
  return Object.freeze({
    events: Object.freeze(events),
    unreadable,
    ...(rows.length >= limit && cursor !== undefined && cursor > 1 ? { nextBefore: cursor } : {}),
  });
}

function accountEventView(row: AccountEventRow): AccountEventView | undefined {
  const kind = accountEventKind(row.eventType);
  const sequenceNumber = sequenceOf(row.sequenceNumber);
  const actor = textField(row.payload, "operatorSub");
  const subject = textField(row.payload, "subjectSub");
  if (
    kind === undefined ||
    sequenceNumber === undefined ||
    actor === undefined ||
    subject === undefined
  ) {
    // Every one of the four carries both addresses by schema, so a row without them is a row this
    // screen cannot describe. It is counted, not rendered with blanks where people belong.
    return undefined;
  }
  return Object.freeze({
    sequenceNumber,
    kind,
    label: ACCOUNT_EVENT_LABEL[kind],
    tone: ACCOUNT_EVENT_TONE[kind],
    subject,
    actor,
    detail: detailOf(kind, row.payload),
    at: row.recordedAt.toISOString(),
  });
}

/**
 * What the entry adds beyond who and whom. A role change names **both** sides, because a trail
 * that names only the new roles does not distinguish a promotion from a demotion.
 */
function detailOf(kind: AccountEventKind, payload: unknown): string {
  if (kind === "role_changed") {
    const from = knownRoles(arrayField(payload, "fromRoles"));
    const to = knownRoles(arrayField(payload, "toRoles"));
    return from.length === 0 || to.length === 0 ? "" : `${from.join(", ")} → ${to.join(", ")}`;
  }
  if (kind === "operator_deactivated") {
    return "";
  }
  const roles = knownRoles(arrayField(payload, "roles"));
  return roles.length === 0 ? "" : `as ${roles.join(", ")}`;
}

/** A payload is whatever the column held. Read by descriptor: no getter is called, no prototype. */
function textField(payload: unknown, key: string): string | undefined {
  if (typeof payload !== "object" || payload === null) {
    return undefined;
  }
  // `PropertyDescriptor.value` is typed `any`, and this payload came out of a jsonb column, so it
  // is named `unknown` and narrowed on the next line rather than carried as `any`.
  const value: unknown = Object.getOwnPropertyDescriptor(payload, key)?.value;
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function arrayField(payload: unknown, key: string): unknown {
  if (typeof payload !== "object" || payload === null) {
    return undefined;
  }
  return Object.getOwnPropertyDescriptor(payload, key)?.value;
}

function sequenceOf(value: bigint): number | undefined {
  const asNumber = Number(value);
  return Number.isSafeInteger(asNumber) && asNumber >= 1 ? asNumber : undefined;
}

/* ------------------------------------------------------------- the two acts */

export type RevokeRefusal = Extract<RevokeInviteResult, { readonly ok: false }>["code"];
export type DeactivateRefusal = Extract<DeactivateMemberResult, { readonly ok: false }>["code"];

export type RevokeState =
  | { readonly status: "idle" }
  | { readonly status: "revoked"; readonly sub: string }
  | { readonly status: "refused"; readonly code: RevokeRefusal };

export type DeactivateState =
  | { readonly status: "idle" }
  | { readonly status: "deactivated"; readonly sub: string }
  | { readonly status: "refused"; readonly code: DeactivateRefusal };

/**
 * One sentence per refusal, keyed by the closed unions the two writers export, so a new code in
 * either is a type error here until it has words. None of them repeats an address or an id back,
 * and each says whether anything changed.
 */
export const REVOKE_TEXT: Readonly<Record<RevokeRefusal, string>> = {
  forbidden: "Only an admin may withdraw an invitation. Nothing changed.",
  not_found: "This register holds no such invitation. Nothing changed.",
  already_claimed:
    "Somebody has already used that invitation, so there is an account now: it is in the members list.",
  already_revoked: "That invitation has already been withdrawn.",
  unavailable: "The register is unavailable. Nothing changed.",
};

export const DEACTIVATE_TEXT: Readonly<Record<DeactivateRefusal, string>> = {
  forbidden: "Only an admin may deactivate a member. Nothing changed.",
  invalid_sub: "That is not an address this register can hold. Nothing changed.",
  self: "You cannot deactivate your own account: nobody here could switch it back on.",
  not_found: "The register holds no account for that address.",
  already_inactive: "That account is already deactivated.",
  last_admin:
    "That is the last active admin, and the register would be left with nobody who can administer it.",
  unavailable: "The register is unavailable. Nothing changed.",
};

export const REVOKE_TONE: Readonly<Record<RevokeRefusal, "warn" | "err">> = {
  forbidden: "err",
  not_found: "warn",
  already_claimed: "warn",
  already_revoked: "warn",
  unavailable: "err",
};

export const DEACTIVATE_TONE: Readonly<Record<DeactivateRefusal, "warn" | "err">> = {
  forbidden: "err",
  invalid_sub: "err",
  self: "warn",
  not_found: "warn",
  already_inactive: "warn",
  last_admin: "warn",
  unavailable: "err",
};

/* --------------------------------------------------------------------- copy */

export const TEAM_SUBTITLE =
  "Everybody who can sign in to this deployment. Every change here is written to the audit chain, and an invitee sets their own password and authenticator.";

export const MEMBERS_HEADING = "Members";

export const MEMBERS_NOTE = "the strongest role a person holds decides what they may do";

export const MEMBERS_EMPTY =
  "The register answered and holds nobody. Whoever administers the database creates the first admin; every account after that is invited from this screen.";

export const INVITES_HEADING = "Open invitations";

export const INVITES_LEAD =
  "A one-time link, used once. Whoever opens it sets their own password and enrols their own authenticator, so no password is ever visible here.";

export const INVITES_EMPTY = "Nobody has an unused invitation.";

/**
 * Why there is no "copy link" beside a row here, which is the whole point of the invitation flow.
 * The register keeps only the token's hash; the link itself existed once, in the state of the press
 * that created it, and a refresh of that screen lost it on purpose.
 */
export const INVITES_NO_LINK =
  "The links themselves are not stored — only a hash of each — so none of them can be shown again. If somebody lost theirs, withdraw it and invite them again.";

/**
 * An expired invitation still holds its address, and this is the only screen that says so. The
 * partial unique index admits one pending row per address whether or not its window has passed.
 */
export const INVITES_EXPIRED_NOTE =
  "An expired link cannot be used, and it still reserves its address. Withdraw it to invite that address again.";

export const PROMOTION_HEADING = "Granting admin needs two admins";

export const PROMOTION_LEAD =
  "An invitation can only ever carry reviewer or operator — the register's own CHECK refuses admin — because a link is claimed by somebody nobody is watching. Admin is meant to be granted by one admin proposing it and a second approving, with the promotion signed into the chain.";

/** Said plainly rather than offered: there is no route behind it yet. */
export const PROMOTION_PENDING =
  "That proposal flow is not built yet, so apart from the admin seeded by whoever installed this deployment, no admin can be created from the console at all.";

export const PROVIDER_LABEL: Readonly<Record<AccountProvider, string>> = {
  password: "password + code",
  google: "Google",
};

/**
 * Said on the button, because it is true and there is nothing else that says it: with no
 * `operator_reactivated` event type there is no reactivation anywhere in this console, so one
 * press is permanent as far as this product is concerned.
 */
export const DEACTIVATE_WARNING = "This cannot be undone from the console.";

export const DEACTIVATE_CONFIRM = "Confirm";

export const ACTIVITY_HEADING = "Recent account activity";

export const ACTIVITY_BADGE = "from the audit hash chain · verifiable";

export const ACTIVITY_EMPTY =
  "No account has been invited, activated or deactivated on this deployment yet.";

/** Withdrawing an invitation has no event type of its own; the screen does not pretend it has. */
export const ACTIVITY_GAP =
  "Withdrawing an invitation is not in this list: there is no event type for it, so the chain holds the invitation and no record of its withdrawal. The accounts themselves are all here.";
