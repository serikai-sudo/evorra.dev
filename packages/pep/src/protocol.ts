import type {
  AuthzDecision,
  Diagnostic,
  DiagnosticCode,
  EngineInfo,
  ValidationBundle,
  ValidationResult,
} from "@mcpshield/policy-engine";
import { z } from "zod";

/**
 * Messages between the main thread and the Cedar worker. Both directions are validated with
 * these schemas: the worker is our own code, but a corrupted or misbehaving worker must fail
 * closed, never be believed. The shapes mirror the policy-engine contract; Cedar never appears.
 */

/** Mirrors policy-engine's input limits for the bundle and the bounds server-factory puts on replies. */
export const PROTOCOL_LIMITS = {
  maxPolicies: 1_000,
  maxPolicySourceLength: 65_536,
  maxSchemaLength: 262_144,
  maxReasons: 1_000,
  maxReasonLength: 128,
  maxDiagnostics: 1_000,
  maxMessageLength: 1_048_576,
  maxLocationLength: 4_096,
  maxVersionLength: 128,
} as const;

const POLICY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export const DIAGNOSTIC_CODES = [
  "invalid_request",
  "invalid_bundle",
  "duplicate_entity",
  "unknown_entity",
  "schema_error",
  "policy_parse_error",
  "policy_too_complex",
  "policy_validation_error",
  "policy_warning",
  "request_error",
  "evaluation_error",
  "engine_error",
] as const satisfies readonly DiagnosticCode[];

/**
 * zod's record() silently drops an own `__proto__` key. Dropping input would make the worker
 * judge a different bundle than the caller holds, so such input is refused before parsing.
 */
export function hasNoOwnProtoKey(input: unknown): boolean {
  return typeof input !== "object" || input === null || !Object.hasOwn(input, "__proto__");
}

const policySet = z
  .unknown()
  .refine(hasNoOwnProtoKey)
  .pipe(
    z
      .record(
        z.string().regex(POLICY_ID_PATTERN),
        z.string().max(PROTOCOL_LIMITS.maxPolicySourceLength),
      )
      .refine((policies) => Object.keys(policies).length <= PROTOCOL_LIMITS.maxPolicies),
  );

export const validationBundleSchema = z.strictObject({
  policies: policySet,
  schema: z.string().max(PROTOCOL_LIMITS.maxSchemaLength),
}) satisfies z.ZodType<ValidationBundle>;

/** Operator configuration; defaults live here and nowhere else. */
export const configSchema = z.strictObject({
  bundle: validationBundleSchema,
  authorizeTimeoutMs: z.int().min(50).max(60_000).default(1_000),
  startupTimeoutMs: z.int().min(1_000).max(120_000).default(15_000),
  maxConsecutiveFailures: z.int().min(1).max(20).default(3),
  recoveryCooldownMs: z.int().min(5_000).max(3_600_000).default(60_000),
  workerMemoryMb: z.int().min(64).max(4_096).default(256),
});

export type ParsedConfig = z.output<typeof configSchema>;

// --- Replies: the policy-engine result shapes, checked on the main thread -----------------

const diagnosticSchema = z.strictObject({
  code: z.enum(DIAGNOSTIC_CODES),
  severity: z.enum(["error", "warning"]),
  message: z.string().max(PROTOCOL_LIMITS.maxMessageLength),
  policyId: z.string().max(PROTOCOL_LIMITS.maxLocationLength).exactOptional(),
  path: z.string().max(PROTOCOL_LIMITS.maxLocationLength).exactOptional(),
}) satisfies z.ZodType<Diagnostic>;

const diagnostics = z.array(diagnosticSchema).max(PROTOCOL_LIMITS.maxDiagnostics);

export const decisionSchema = z.strictObject({
  decision: z.enum(["allow", "deny"]),
  reasons: z.array(z.string().max(PROTOCOL_LIMITS.maxReasonLength)).max(PROTOCOL_LIMITS.maxReasons),
  errors: diagnostics,
}) satisfies z.ZodType<AuthzDecision>;

export const validationResultSchema = z.strictObject({
  valid: z.boolean(),
  errors: diagnostics,
  warnings: diagnostics,
}) satisfies z.ZodType<ValidationResult>;

export const engineInfoSchema = z.strictObject({
  backend: z.literal("cedar"),
  backendVersion: z.string().min(1).max(PROTOCOL_LIMITS.maxVersionLength),
  languageVersion: z.string().min(1).max(PROTOCOL_LIMITS.maxVersionLength),
}) satisfies z.ZodType<EngineInfo>;

// --- Main thread -> worker ---------------------------------------------------------------

const seq = z.int();

/**
 * The bundle of an `authorize` call. When the caller's policies and schema are text-equal to the
 * bundle the worker started with, only the entities travel (`init`); otherwise the caller's
 * snapshot travels as is, so the worker judges exactly what the caller passed.
 */
const callBundleSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("init"), entities: z.unknown() }),
  z.strictObject({ kind: z.literal("inline"), value: z.unknown() }),
]);

export const inboundSchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("authorize"),
    seq,
    request: z.unknown(),
    bundle: callBundleSchema,
  }),
  z.strictObject({ type: z.literal("validate"), seq, bundle: z.unknown() }),
]);

export type InboundMessage = z.output<typeof inboundSchema>;
export type CallBundle = z.output<typeof callBundleSchema>;

// --- Worker -> main thread ---------------------------------------------------------------

export const INIT_FAILURE_REASONS = ["engine_load_failed", "invalid_worker_data"] as const;

export type InitFailureReason = (typeof INIT_FAILURE_REASONS)[number];

export type ControlMessage =
  | {
      readonly type: "ready";
      readonly info: EngineInfo;
      readonly validation: ValidationResult;
    }
  | { readonly type: "init_failed"; readonly reason: InitFailureReason };

export const controlSchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("ready"),
    info: engineInfoSchema,
    validation: validationResultSchema,
  }),
  z.strictObject({ type: z.literal("init_failed"), reason: z.enum(INIT_FAILURE_REASONS) }),
]) satisfies z.ZodType<ControlMessage>;

/** `poisoned`: the worker's Cedar instance trapped; the main thread replaces the worker. */
export type ReplyMessage =
  | {
      readonly type: "decision";
      readonly seq: number;
      readonly decision: AuthzDecision;
      readonly poisoned: boolean;
    }
  | {
      readonly type: "validation";
      readonly seq: number;
      readonly result: ValidationResult;
      readonly poisoned: boolean;
    };

export const replySchema = z.discriminatedUnion("type", [
  z.strictObject({
    type: z.literal("decision"),
    seq,
    decision: decisionSchema,
    poisoned: z.boolean(),
  }),
  z.strictObject({
    type: z.literal("validation"),
    seq,
    result: validationResultSchema,
    poisoned: z.boolean(),
  }),
]) satisfies z.ZodType<ReplyMessage>;

// --- Shared memory signal -------------------------------------------------------------------

/** Values of the Int32 cell the worker uses to wake the blocked main thread. */
export const SIGNAL = {
  waiting: 0,
  replied: 1,
  /** Sticky: set by the worker's exit hook so a dead worker is detected without a deadline. */
  exited: 2,
} as const;

/** Lets the main thread, blocked in Atomics.wait, continue at once. */
export function notify(signal: Int32Array, value: number): void {
  Atomics.store(signal, 0, value);
  Atomics.notify(signal, 0);
}

export function isSharedSignal(value: unknown): value is Int32Array {
  return (
    value instanceof Int32Array && value.buffer instanceof SharedArrayBuffer && value.length >= 1
  );
}

// --- Fixed texts of the main thread's own fail-closed answers ------------------------------

export const PEP_MESSAGES = {
  deadline:
    "authorization engine did not answer within the deadline; the decision fails closed to deny",
  workerExit: "authorization engine exited while deciding; the decision fails closed to deny",
  restarting: "authorization engine is restarting; the decision fails closed to deny",
  broken:
    "authorization engine is unavailable: the worker respawn budget is exhausted; restart required",
  closed: "authorization engine is closed; the decision fails closed to deny",
  invalidReply:
    "authorization engine returned an unexpected answer; the decision fails closed to deny",
  notTransferable:
    "input could not be transferred to the authorization engine; the decision fails closed to deny",
  notPlainData: "input must be plain data (own enumerable data properties, well-formed strings)",
  engineFailure: "authorization engine failure; the decision fails closed to deny",
  protocolViolation: "message does not conform to the worker protocol",
} as const;

export function pepDiagnostic(
  code: DiagnosticCode,
  message: string,
  location: { readonly path?: string } = {},
): Diagnostic {
  return { code, severity: "error", message, ...location };
}

export function pepDeny(errors: readonly Diagnostic[]): AuthzDecision {
  return { decision: "deny", reasons: [], errors };
}

export function pepInvalid(errors: readonly Diagnostic[]): ValidationResult {
  return { valid: false, errors, warnings: [] };
}
