/**
 * Rows of `audit_events`, shaped into the decisions one screen shows.
 *
 * Pure, so every rule below can be tested without a database. The chain is the only record of a
 * decision, and reading it takes care, because what the chain holds is not what a table of calls
 * would hold if someone had designed one:
 *
 * - one call is up to three rows (`authorize`, then `upstream_ok` or `upstream_error`, then
 *   `deny_response`), joined by `requestId`;
 * - the rows of one call are not guaranteed to be in logical order. A sink that commits late after
 *   its deadline can leave `deny_response` before its own `authorize`, and can leave `upstream_ok`
 *   and `deny_response` on the same call, which means the upstream ran and the client got nothing;
 * - `requestContext` is not in the record at all, so no branch, no hour and no data class;
 * - there is no duration anywhere, and no display name for an agent or a user;
 * - a tool name that failed the factory's pattern is stored as the literal `[invalid]`;
 * - a request turned away at admission has no `authorize` row and no `requestId` at all, so the
 *   chain is not a census of attempts;
 * - a call that failed at identity, at the PDP or on the quota has no `authorize` row either, only
 *   an `upstream_error`. Reading the chain for `authorize` alone would hide exactly the traffic an
 *   operator most wants to see: a flood of forged tokens would leave the screen saying there were
 *   no calls at all.
 *
 * Every one of those is surfaced rather than smoothed over.
 */

/** What the loader selects per row. `payload` is the stored object, already parsed. */
export type AuditRow = {
  readonly sequenceNumber: bigint;
  readonly requestId: string;
  readonly eventType: string;
  readonly toolName: string | null;
  readonly occurredAt: Date;
  readonly payload: unknown;
};

/** How a call ended, as the chain can tell it. */
export type DecisionOutcome =
  /** `upstream_ok`: the tool ran and its result was recorded. */
  | { readonly kind: "ok" }
  /** `upstream_error`: one of the nine fixed codes, or none when the row did not carry one. */
  | { readonly kind: "error"; readonly code?: string }
  /** `deny_response`: the client was told no. */
  | { readonly kind: "denied" }
  /**
   * `upstream_ok` and `deny_response` on one call. The tool ran and the client got nothing,
   * which a late audit write makes possible and which the screen must not hide.
   */
  | { readonly kind: "ran_then_denied" }
  /** Only the `authorize` row is in the chain so far. */
  | { readonly kind: "pending" };

type RequestBase = {
  readonly requestId: string;
  readonly sequenceNumber: number;
  /** ISO 8601 with milliseconds, as the payload carries it. */
  readonly at: string;
  readonly toolName: string;
  readonly outcome: DecisionOutcome;
  /** True when the rows of this call arrived out of their logical order. */
  readonly outOfOrder: boolean;
};

/**
 * One request, as the chain records it. Two kinds, because the chain really does hold two.
 *
 * A `decided` request reached the PDP and the chain says who asked and what the policy answered.
 * An `undecided` one never reached it: identity failed, the PDP itself failed, or the quota
 * refused, and the chain holds only the request id, the tool, the instant and a fixed code. It
 * knows no agent for it, because `upstream_error` carries none. Rendering it as a refusal would
 * claim the policy decided something, and leaving it out would hide the attempt.
 */
export type DecisionRow =
  | (RequestBase & {
      readonly kind: "decided";
      readonly agentId: string;
      /** Absent for a call made with no user behind it. */
      readonly onBehalfOf?: string;
      readonly decision: "allow" | "deny";
      /** The fixed code of a deny the factory made before the PDP, when there is one. */
      readonly code?: string;
      /** Ids of the policies the PDP named. Policy ids, never prose. */
      readonly reasons: readonly string[];
    })
  | (RequestBase & {
      readonly kind: "undecided";
      /** The fixed failure code, when the row carries a readable one. */
      readonly code?: string;
    });

export type DecisionSummary = {
  readonly allowed: number;
  readonly denied: number;
  /** Requests that never reached a decision: identity, the PDP itself, or the quota. */
  readonly undecided: number;
  readonly total: number;
};

/** What a read of the chain produced, with the rows it could not read counted rather than lost. */
export type DecisionsRead = {
  readonly rows: readonly DecisionRow[];
  /**
   * `authorize` rows whose payload could not be read. On an audit screen a row nobody can read is
   * itself a finding, so it is counted and shown. Swallowing it would quietly shrink the sample
   * the summary is computed over, which is the one number on the screen that has to add up.
   */
  readonly unreadable: number;
};

/** The longest id a row renders in full; the column accepts up to 4096 characters. */
const MAX_ID_CHARS = 64;

/**
 * Characters that would reorder, hide or break a line of text; the column constrains none of them.
 *
 * `Cf` is the invisible formatting class, bidi overrides included. `Cc` is the control class, the
 * newline and the tab among them. `Zl` and `Zp` are U+2028 and U+2029, which are neither and still
 * end a line in a renderer.
 */
const UNSAFE = /[\p{Cf}\p{Cc}\p{Zl}\p{Zp}]/gu;

/**
 * An identifier from the chain, safe to render and short enough for a row.
 *
 * `agentId` and `onBehalfOf` are free text of up to 4096 characters chosen by whoever issued the
 * token. They are stripped of the invisible characters and truncated, because a row is read by a
 * person and the full value belongs in a query, not in a table cell.
 */
export function shortId(value: unknown): string {
  if (typeof value !== "string") {
    return "";
  }
  const clean = value.replace(UNSAFE, "").trim();
  if (clean.length <= MAX_ID_CHARS) {
    return clean;
  }
  /**
   * Cut on a code point, not a code unit: `slice` between a surrogate pair leaves a lone
   * surrogate, which is not text at all and renders as a replacement glyph. Iterating is how a
   * string yields code points without `Intl.Segmenter`, whose grapheme rules follow the ICU build
   * and would make a truncated id depend on the runtime.
   *
   * A combining sequence can still be split, which is cosmetic: the result is valid text.
   */
  let cut = "";
  let taken = 0;
  for (const codePoint of clean) {
    if (taken >= MAX_ID_CHARS) {
      break;
    }
    cut += codePoint;
    taken += 1;
  }
  return `${cut}…`;
}

type AuthorizePayload = {
  readonly requestId: string;
  readonly toolName: string;
  readonly decision: "allow" | "deny";
  readonly reasons: readonly string[];
  readonly code?: string;
  readonly agentId: string;
  readonly onBehalfOf?: string;
  readonly timestamp: string;
};

function field(payload: unknown, key: string): unknown {
  return typeof payload === "object" && payload !== null
    ? Object.getOwnPropertyDescriptor(payload, key)?.value
    : undefined;
}

function strings(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

/**
 * The `authorize` payload, or nothing.
 *
 * Read defensively although the writer validated it: this is a row from a database that the
 * screen does not control, and a row whose shape it cannot read is a row it leaves out rather
 * than a page that fails.
 */
function authorizeOf(row: AuditRow): AuthorizePayload | undefined {
  const decision = field(row.payload, "decision");
  const agentId = field(row.payload, "agentId");
  const toolName = field(row.payload, "toolName");
  const timestamp = field(row.payload, "timestamp");
  if (
    (decision !== "allow" && decision !== "deny") ||
    typeof agentId !== "string" ||
    typeof toolName !== "string" ||
    typeof timestamp !== "string"
  ) {
    return undefined;
  }
  const code = field(row.payload, "code");
  const onBehalfOf = field(row.payload, "onBehalfOf");
  return {
    requestId: row.requestId,
    toolName,
    decision,
    reasons: strings(field(row.payload, "reasons")),
    ...(typeof code === "string" ? { code } : {}),
    agentId,
    ...(typeof onBehalfOf === "string" ? { onBehalfOf } : {}),
    timestamp,
  };
}

/**
 * One outcome per call, from whichever sibling rows are in the chain.
 *
 * The rule, stated once. `upstream_ok` together with `deny_response` is its own answer, because
 * both happened and neither cancels the other: the tool ran and the client got nothing. Otherwise
 * an `upstream_error` wins over a `deny_response`, because `deny()` in the factory writes a
 * `deny_response` on every refusing path — so the refusal is implied by the error, while the code
 * is the only thing that says why. And the sibling that decides is never simply the newest one,
 * since a late commit makes sequence order meaningless inside one call.
 */
function outcomeOf(entry: Siblings): DecisionOutcome {
  const ok = entry.kinds.has("upstream_ok");
  const denied = entry.kinds.has("deny_response");
  if (ok && denied) {
    return { kind: "ran_then_denied" };
  }
  if (entry.sawError) {
    return entry.errorCode === undefined
      ? { kind: "error" }
      : { kind: "error", code: entry.errorCode };
  }
  if (denied) {
    return { kind: "denied" };
  }
  return ok ? { kind: "ok" } : { kind: "pending" };
}

type Siblings = {
  readonly kinds: Set<string>;
  sawError: boolean;
  errorCode?: string;
  minSequence: bigint;
  /** The first sibling of this request, for a row the chain never gave an `authorize`. */
  readonly first: AuditRow;
};

/**
 * Groups rows into decisions, newest first.
 *
 * Only `authorize` rows become decisions: they are the ones that carry who asked for what and what
 * the policy answered. Operator events are not decisions and are dropped here even if the caller
 * passes them, so a policy approval can never appear as an agent's call.
 */
export function readDecisions(rows: readonly AuditRow[]): DecisionsRead {
  let unreadable = 0;
  const decisions = toDecisionRows(rows, () => {
    unreadable += 1;
  });
  return Object.freeze({ rows: decisions, unreadable });
}

export function toDecisionRows(
  rows: readonly AuditRow[],
  onUnreadable: () => void = () => undefined,
): readonly DecisionRow[] {
  const siblings = new Map<string, Siblings>();
  for (const row of rows) {
    if (
      row.eventType !== "upstream_ok" &&
      row.eventType !== "upstream_error" &&
      row.eventType !== "deny_response"
    ) {
      continue;
    }
    const entry =
      siblings.get(row.requestId) ??
      ({
        kinds: new Set<string>(),
        sawError: false,
        minSequence: row.sequenceNumber,
        first: row,
      } satisfies Siblings);
    entry.kinds.add(row.eventType);
    if (row.sequenceNumber < entry.minSequence) {
      entry.minSequence = row.sequenceNumber;
    }
    if (row.eventType === "upstream_error") {
      const code = field(row.payload, "code");
      // No substitute code. `internal_error` is a real code the factory emits, and putting it on
      // a row whose own code could not be read would be the screen inventing one.
      entry.sawError = true;
      if (typeof code === "string") {
        entry.errorCode = code;
      }
    }
    siblings.set(row.requestId, entry);
  }

  const decisions: DecisionRow[] = [];
  const decided = new Set<string>();
  for (const row of rows) {
    if (row.eventType !== "authorize") {
      continue;
    }
    const payload = authorizeOf(row);
    if (payload === undefined) {
      onUnreadable();
      continue;
    }
    decided.add(row.requestId);
    const sibling = siblings.get(row.requestId);
    decisions.push(
      Object.freeze({
        kind: "decided",
        requestId: row.requestId,
        sequenceNumber: Number(row.sequenceNumber),
        at: payload.timestamp,
        agentId: shortId(payload.agentId),
        ...(payload.onBehalfOf === undefined ? {} : { onBehalfOf: shortId(payload.onBehalfOf) }),
        toolName: payload.toolName,
        decision: payload.decision,
        ...(payload.code === undefined ? {} : { code: payload.code }),
        reasons: Object.freeze([...payload.reasons]),
        outcome: sibling === undefined ? ({ kind: "pending" } as const) : outcomeOf(sibling),
        // A sibling committed before the `authorize` it belongs to: the sink wrote late.
        outOfOrder: sibling !== undefined && sibling.minSequence < row.sequenceNumber,
      }),
    );
  }

  // Requests the chain holds with no `authorize` of their own: identity, the PDP or the quota
  // refused before the policy was consulted. The chain knows no agent for them, and that is the
  // whole point of showing them as a different kind of row rather than as a refusal.
  for (const [requestId, entry] of siblings) {
    if (decided.has(requestId)) {
      continue;
    }
    const timestamp = field(entry.first.payload, "timestamp");
    decisions.push(
      Object.freeze({
        kind: "undecided",
        requestId,
        sequenceNumber: Number(entry.minSequence),
        at: typeof timestamp === "string" ? timestamp : entry.first.occurredAt.toISOString(),
        toolName: entry.first.toolName ?? "",
        ...(entry.errorCode === undefined ? {} : { code: entry.errorCode }),
        outcome: outcomeOf(entry),
        outOfOrder: false,
      }),
    );
  }

  // Newest first, by the sequence the chain assigned. Within one call that order means nothing,
  // which is why `outOfOrder` exists; between calls it is the order they were recorded.
  decisions.sort((left, right) => right.sequenceNumber - left.sequenceNumber);
  return Object.freeze(decisions);
}

/**
 * How the decisions that were read came out.
 *
 * Of the sample, never of the chain: counting the whole chain by decision would mean a sequential
 * scan with a jsonb extraction on every row, because nothing in `audit_events` is indexed by
 * decision. The screen says which it is showing.
 */
export function summariseDecisions(rows: readonly DecisionRow[]): DecisionSummary {
  let allowed = 0;
  let denied = 0;
  let undecided = 0;
  for (const row of rows) {
    if (row.kind === "undecided") {
      undecided += 1;
    } else if (row.decision === "allow") {
      allowed += 1;
    } else {
      denied += 1;
    }
  }
  return Object.freeze({ allowed, denied, undecided, total: rows.length });
}
