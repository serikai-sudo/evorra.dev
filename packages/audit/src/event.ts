import { z } from "zod";

import { AuditError } from "./errors";
import { canonicalize } from "./hash";
import {
  OPERATOR_EVENT_KINDS,
  POLICY_EVENT_KINDS,
  OPERATOR_OUTCOMES,
  type AuditRecord,
  type AuthorizeDenyCode,
  type OperatorEventKind,
  type UpstreamErrorCode,
} from "./types";

/**
 * Untrusted event -> strictly validated, canonical payload. The stored payload is the whole event
 * with `timestamp` as an ISO 8601 string, plus `recordedAt` (taken by the writer under the chain
 * lock). The indexed columns are derived from it, never supplied separately, so verify can check
 * that columns and payload agree.
 */

/** Largest stored payload (canonical UTF-8 bytes); verify refuses to parse anything bigger. */
export const MAX_PAYLOAD_BYTES = 262_144;
/** Room left for `recordedAt`, which the writer adds. */
const MAX_EVENT_BYTES = MAX_PAYLOAD_BYTES - 1_024;

const AUTHORIZE_DENY_CODES = [
  "unknown_tool",
  "invalid_arguments",
  "fail_closed",
] as const satisfies readonly AuthorizeDenyCode[];

const UPSTREAM_ERROR_CODES = [
  "principal_resolve_failed",
  "pdp_failed",
  "upstream_failed",
  "upstream_timeout",
  "upstream_reported_error",
  "upstream_invalid_result",
  "request_cancelled",
  "resource_exhausted",
  "internal_error",
] as const satisfies readonly UpstreamErrorCode[];

/** `op-` plus a uuid; an operator action is not a tool call and carries no call id. */
const OPERATOR_REQUEST_ID_PATTERN =
  /^op-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const IR_HASH_PATTERN = /^[0-9a-f]{32}$/;

/** Compile-time completeness: every union member has a literal above. */
type MissingDenyCode = Exclude<AuthorizeDenyCode, (typeof AUTHORIZE_DENY_CODES)[number]>;
type MissingUpstreamCode = Exclude<UpstreamErrorCode, (typeof UPSTREAM_ERROR_CODES)[number]>;
type MissingOperatorKind = Exclude<OperatorEventKind, (typeof OPERATOR_EVENT_KINDS)[number]>;
/** The policy kinds are the operator kinds minus the login, and the schema covers both halves. */
type MissingPolicyKind = Exclude<
  OperatorEventKind,
  "operator_login" | (typeof POLICY_EVENT_KINDS)[number]
>;
export const EVENT_CODES_COMPLETE: [
  MissingDenyCode,
  MissingUpstreamCode,
  MissingOperatorKind,
  MissingPolicyKind,
] extends [never, never, never, never]
  ? true
  : never = true;

/** server-factory's tool-name rule, or its placeholder for a malformed requested name. */
const TOOL_NAME_PATTERN = /^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|\[invalid\])$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/;
/** Timestamps outside [1970, 10000) are rejected: ISO form stays 4-digit, Postgres can store it. */
const MIN_TIME = Date.UTC(1970, 0, 1);
const MAX_TIME = Date.UTC(10_000, 0, 1) - 1;

const text = z.string().min(1).max(4_096);

/**
 * An operator's identity, in the one spelling the whole system uses: an email address, already
 * lowercase and NFC-composed, free of controls, bidi marks and invisibles. The rule is the
 * operator token's and `operator_accounts`'s, written out here because this package must not
 * depend on @mcpshield/identity or @mcpshield/security-ir — it writes rows, and pulling Cedar in
 * behind a predicate would be the wrong edge. A failed login carries an attacker-chosen subject,
 * so bounding it is what keeps the trail readable.
 */
const OPERATOR_SUBJECT = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

/** Ranges of invisibles and bidi controls, written out by code point rather than as a class. */
const UNSAFE_RANGES: readonly (readonly [number, number])[] = [
  [0x00, 0x1f],
  [0x7f, 0x9f],
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

function hasUnsafeCharacter(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (UNSAFE_RANGES.some(([from, to]) => code >= from && code <= to)) {
      return true;
    }
  }
  return false;
}

const operatorSubject = z
  .string()
  .min(1)
  .max(256)
  .refine(
    (value) =>
      OPERATOR_SUBJECT.test(value) &&
      value === value.toLowerCase() &&
      value === value.normalize("NFC") &&
      !hasUnsafeCharacter(value),
  );
const requestId = z.string().min(1).max(128);
const toolName = z.string().regex(TOOL_NAME_PATTERN);
const timestamp = z
  .date()
  .refine((value) => value.getTime() >= MIN_TIME && value.getTime() <= MAX_TIME);

const eventSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("authorize"),
    requestId,
    toolName,
    decision: z.enum(["allow", "deny"]),
    reasons: z.array(z.string().min(1).max(128)).max(1_000),
    code: z.enum(AUTHORIZE_DENY_CODES).exactOptional(),
    agentId: text,
    onBehalfOf: text.exactOptional(),
    argumentsDigest: z.string().regex(DIGEST_PATTERN).exactOptional(),
    timestamp,
  }),
  z.strictObject({ kind: z.literal("upstream_ok"), requestId, toolName, timestamp }),
  z.strictObject({
    kind: z.literal("upstream_error"),
    requestId,
    toolName,
    code: z.enum(UPSTREAM_ERROR_CODES),
    timestamp,
  }),
  z.strictObject({ kind: z.literal("deny_response"), requestId, toolName, timestamp }),
  // Operator actions (domain 20). No tool: an operator changes policy, they do not invoke one.
  // `outcome` is a closed set, so a record says that a login failed and nothing more. A login
  // names no version and a policy action always names one: an approval of nothing is not a
  // record this chain accepts.
  z.strictObject({
    kind: z.literal("operator_login"),
    requestId: z.string().regex(OPERATOR_REQUEST_ID_PATTERN),
    operatorSub: operatorSubject,
    outcome: z.enum(OPERATOR_OUTCOMES),
    timestamp,
  }),
  ...POLICY_EVENT_KINDS.map((kind) =>
    z.strictObject({
      kind: z.literal(kind),
      requestId: z.string().regex(OPERATOR_REQUEST_ID_PATTERN),
      operatorSub: operatorSubject,
      outcome: z.enum(OPERATOR_OUTCOMES),
      versionNumber: z.int().min(1).max(Number.MAX_SAFE_INTEGER),
      irHash: z.string().regex(IR_HASH_PATTERN),
      timestamp,
    }),
  ),
]) satisfies z.ZodType<AuditRecord>;

export type PreparedEvent = {
  /** JSON value stored in `payload` and hashed. */
  readonly payload: Readonly<Record<string, unknown>>;
  /** `canonicalize(payload)`: the exact text written to the jsonb column. */
  readonly canonical: string;
  readonly columns: {
    readonly requestId: string;
    readonly eventType: AuditRecord["kind"];
    /** NULL for an operator action; the column is nullable since migration 0004. */
    readonly toolName: string | null;
    readonly occurredAt: Date;
  };
};

/** zod parse that never lets a caller's own error out (throwing getters, Proxy traps). */
function parseEvent(input: unknown): AuditRecord {
  let result: ReturnType<typeof eventSchema.safeParse>;
  try {
    result = eventSchema.safeParse(input);
  } catch {
    throw new AuditError("invalid_event");
  }
  if (!result.success) {
    throw new AuditError("invalid_event");
  }
  return result.data;
}

/**
 * Validates and canonicalizes one event. Values are read once (zod builds a fresh object), so a
 * getter or later mutation cannot change what is hashed. Throws `AuditError` with
 * `invalid_event` (also above MAX_PAYLOAD_BYTES) or `non_canonicalizable_payload`.
 */
export function prepareEvent(input: unknown): PreparedEvent {
  const event = parseEvent(input);
  const occurredAt = new Date(event.timestamp.getTime());
  const payload: Readonly<Record<string, unknown>> = {
    ...event,
    timestamp: occurredAt.toISOString(),
  };
  const canonical = canonicalize(payload);
  if (Buffer.byteLength(canonical, "utf8") > MAX_EVENT_BYTES) {
    throw new AuditError("invalid_event");
  }
  return {
    payload,
    canonical,
    columns: {
      requestId: event.requestId,
      eventType: event.kind,
      toolName: "toolName" in event ? event.toolName : null,
      occurredAt,
    },
  };
}

/** The payload as stored: the event plus the writer's `recordedAt` (ISO 8601, milliseconds). */
export function storedPayload(
  prepared: PreparedEvent,
  recordedAt: Date,
): { readonly payload: Readonly<Record<string, unknown>>; readonly canonical: string } {
  const payload = { ...prepared.payload, recordedAt: recordedAt.toISOString() };
  return { payload, canonical: canonicalize(payload) };
}
