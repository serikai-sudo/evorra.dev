import type { StatusTone } from "@mcpshield/ui/components/status-pill";

import { shortId } from "./decisions";

/**
 * One row of `audit_events`, shaped into the line the activity screen shows.
 *
 * Pure, so every rule is testable without a database. The chain mixes an agent's tool calls and an
 * operator's actions in the one order they happened, and this reads both without pretending either
 * is the other: an operator login is not a tool call and names no tool, and a policy approval is
 * about a version, not a request.
 */

/** What the loader selects per row. `payload` is the stored object, already parsed. */
export type EventRow = {
  readonly sequenceNumber: bigint;
  readonly requestId: string;
  readonly eventType: string;
  readonly toolName: string | null;
  readonly recordedAt: Date;
  readonly payload: unknown;
};

export type EventView = {
  readonly sequenceNumber: number;
  /** The event type and, where it has one, its outcome: `authorize allow`, `login invalid_totp`. */
  readonly label: string;
  readonly tone: StatusTone;
  /** Who acted: an agent id or an operator address, shortened. `—` when the row names neither. */
  readonly actor: string;
  /** What it concerned: a tool, or a policy version. `—` when neither. */
  readonly subject: string;
  /** ISO 8601 with milliseconds; the screen renders it as an absolute UTC instant. */
  readonly at: string;
  /** The payload, pretty-printed, for the row's drawer. */
  readonly payloadJson: string;
};

/** A field of the payload, read without trusting its shape. */
function field(payload: unknown, key: string): string | undefined {
  if (typeof payload !== "object" || payload === null) {
    return undefined;
  }
  const value: unknown = Object.getOwnPropertyDescriptor(payload, key)?.value;
  return typeof value === "string" ? value : undefined;
}

function numberField(payload: unknown, key: string): number | undefined {
  if (typeof payload !== "object" || payload === null) {
    return undefined;
  }
  const value: unknown = Object.getOwnPropertyDescriptor(payload, key)?.value;
  return typeof value === "number" ? value : undefined;
}

/**
 * The event type and outcome, with a tone. Deny-shaped events read `err`, a plain success `ok`,
 * an operator's governance action `accent`, and anything the screen does not recognise `neutral`
 * rather than a colour it cannot justify.
 */
function classify(row: EventRow): { readonly label: string; readonly tone: StatusTone } {
  switch (row.eventType) {
    case "authorize": {
      const decision = field(row.payload, "decision");
      return decision === "allow"
        ? { label: "authorize allow", tone: "ok" }
        : { label: "authorize deny", tone: "err" };
    }
    case "upstream_ok":
      return { label: "upstream ok", tone: "ok" };
    case "upstream_error":
      return { label: `upstream error${suffix(field(row.payload, "code"))}`, tone: "err" };
    case "deny_response":
      return { label: "deny response", tone: "warn" };
    case "operator_login": {
      const outcome = field(row.payload, "outcome");
      return outcome === "success"
        ? { label: "operator login", tone: "info" }
        : { label: `operator login${suffix(outcome)}`, tone: "err" };
    }
    case "policy_proposed":
      return { label: "policy proposed", tone: "info" };
    case "policy_approved":
      return { label: "policy approved", tone: "accent" };
    case "policy_deployed":
      return { label: "policy deployed", tone: "accent" };
    default:
      return { label: row.eventType, tone: "neutral" };
  }
}

function suffix(value: string | undefined): string {
  return value === undefined ? "" : ` · ${value}`;
}

/** The subject of a row: the tool it names, or the policy version it concerns. */
function subjectOf(row: EventRow): string {
  if (row.toolName !== null && row.toolName.length > 0) {
    return row.toolName;
  }
  const version = numberField(row.payload, "versionNumber");
  return version === undefined ? "–" : `policy #${String(version)}`;
}

/** The actor of a row: an agent, or the operator who acted. */
function actorOf(row: EventRow): string {
  const agent = field(row.payload, "agentId");
  if (agent !== undefined) {
    return shortId(agent);
  }
  const operator = field(row.payload, "operatorSub");
  return operator === undefined ? "–" : shortId(operator);
}

export function toEventView(row: EventRow): EventView {
  const { label, tone } = classify(row);
  const sequenceNumber = Number(row.sequenceNumber);
  return Object.freeze({
    sequenceNumber: Number.isSafeInteger(sequenceNumber) ? sequenceNumber : 0,
    label,
    tone,
    actor: actorOf(row),
    subject: subjectOf(row),
    at: row.recordedAt.toISOString(),
    payloadJson: stringify(row.payload),
  });
}

/** The payload for the drawer, or a fixed note when it could not be rendered. */
function stringify(payload: unknown): string {
  try {
    return JSON.stringify(payload, null, 2);
  } catch {
    return "{ unreadable payload }";
  }
}

export type ActivityRead = {
  readonly events: readonly EventView[];
  /** The sequence number to page before, or `undefined` when this is the oldest page shown. */
  readonly nextBefore?: number;
};

export function readActivity(rows: readonly EventRow[], limit: number): ActivityRead {
  const events = rows.map(toEventView);
  const oldest = events.at(-1);
  return Object.freeze({
    events: Object.freeze(events),
    ...(events.length >= limit && oldest !== undefined
      ? { nextBefore: oldest.sequenceNumber }
      : {}),
  });
}
