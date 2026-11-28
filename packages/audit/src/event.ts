import { z } from "zod";

import { AuditError } from "./errors";
import { canonicalize } from "./hash";
import type { AuditEvent, AuthorizeDenyCode, UpstreamErrorCode } from "./types";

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

/** Compile-time completeness: every union member has a literal above. */
type MissingDenyCode = Exclude<AuthorizeDenyCode, (typeof AUTHORIZE_DENY_CODES)[number]>;
type MissingUpstreamCode = Exclude<UpstreamErrorCode, (typeof UPSTREAM_ERROR_CODES)[number]>;
export const EVENT_CODES_COMPLETE: [MissingDenyCode, MissingUpstreamCode] extends [never, never]
  ? true
  : never = true;

/** server-factory's tool-name rule, or its placeholder for a malformed requested name. */
const TOOL_NAME_PATTERN = /^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,127}|\[invalid\])$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/;
/** Timestamps outside [1970, 10000) are rejected: ISO form stays 4-digit, Postgres can store it. */
const MIN_TIME = Date.UTC(1970, 0, 1);
const MAX_TIME = Date.UTC(10_000, 0, 1) - 1;

const text = z.string().min(1).max(4_096);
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
]) satisfies z.ZodType<AuditEvent>;

export type PreparedEvent = {
  /** JSON value stored in `payload` and hashed. */
  readonly payload: Readonly<Record<string, unknown>>;
  /** `canonicalize(payload)`: the exact text written to the jsonb column. */
  readonly canonical: string;
  readonly columns: {
    readonly requestId: string;
    readonly eventType: AuditEvent["kind"];
    readonly toolName: string;
    readonly occurredAt: Date;
  };
};

/** zod parse that never lets a caller's own error out (throwing getters, Proxy traps). */
function parseEvent(input: unknown): AuditEvent {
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
      toolName: event.toolName,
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
