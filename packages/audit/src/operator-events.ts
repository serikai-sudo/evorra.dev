import { randomUUID } from "node:crypto";

import { AuditError } from "./errors";
import { createAuditAppender } from "./postgres-sink";
import {
  OPERATOR_OUTCOMES,
  POLICY_EVENT_KINDS,
  type AuditSinkConfig,
  type OperatorEvent,
  type OperatorOutcome,
  type PolicyEventKind,
} from "./types";

/**
 * Writing what an operator did (domain 20, step 20a). Until this existed, a policy change left no
 * trace at all: the control plane recompiled and re-ran the attack suite, and then nothing was
 * recorded anywhere, so there was no way to say afterwards who proposed a rule, who approved it
 * or when it went live.
 *
 * These records go into `audit_events`, the same table and the same SHA-256 hash chain as an
 * agent's calls, through the same transaction and the same `audit_chain_lock`. That is the point:
 * one `verifyAuditChain` and one set of signed checkpoints then cover an operator's decisions and
 * an agent's calls together, in the order they actually happened. The event type is a separate
 * TypeScript type (`OperatorEvent`) because `AuditEvent` mirrors the port of
 * @mcpshield/server-factory byte for byte and the factory must not declare events it never emits.
 *
 * What never reaches a record: the password, the TOTP seed, the submitted code, the signature.
 * `outcome` is a closed set of codes, so a record says that a login failed and not why in detail.
 */

export type OperatorAuditWriter = {
  /** Appends one operator action. Rejects with `AuditError`; never retries. */
  record(event: OperatorEvent): Promise<void>;
};

type ActionBase = {
  readonly operatorSub: string;
  readonly outcome: OperatorOutcome;
  /** Injected so a caller's records are reproducible; defaults to the wall clock. */
  readonly now?: () => number;
};

/**
 * Two shapes, like the event itself: a login names no policy version and a policy action always
 * names one. An approval of nothing, or a login that claims a version, is an incoherent record,
 * and a reader of the trail cannot tell an incoherent record from a true one.
 */
export type OperatorActionInput =
  | ({ readonly kind: "operator_login" } & ActionBase)
  | ({
      readonly kind: PolicyEventKind;
      readonly versionNumber: number;
      readonly irHash: string;
    } & ActionBase);

const MAX_INSTANT = 8_640_000_000_000_000;

function isPolicyKind(value: unknown): value is PolicyEventKind {
  return typeof value === "string" && POLICY_EVENT_KINDS.includes(value as PolicyEventKind);
}

function isOutcome(value: unknown): value is OperatorOutcome {
  return typeof value === "string" && OPERATOR_OUTCOMES.includes(value as OperatorOutcome);
}

/** `op-` plus a uuid: an operator action is not a tool call and has no call id. */
export function operatorRequestId(): string {
  return `op-${randomUUID()}`;
}

/**
 * Builds the event. Separate from the write so a caller can hash, inspect or test a record
 * without a database, exactly as `prepareEvent` allows for an agent event. Throws
 * `AuditError("invalid_event")` on anything the chain would not accept.
 */
export function buildOperatorEvent(input: unknown): OperatorEvent {
  if (typeof input !== "object" || input === null) {
    throw new AuditError("invalid_event");
  }
  const kind: unknown = Reflect.get(input, "kind");
  const operatorSub: unknown = Reflect.get(input, "operatorSub");
  const outcome: unknown = Reflect.get(input, "outcome");
  const versionNumber: unknown = Reflect.get(input, "versionNumber");
  const irHash: unknown = Reflect.get(input, "irHash");
  const now: unknown = Reflect.get(input, "now");
  const isLogin = kind === "operator_login";
  if (
    (!isLogin && !isPolicyKind(kind)) ||
    !isOutcome(outcome) ||
    typeof operatorSub !== "string" ||
    operatorSub.length === 0 ||
    (now !== undefined && typeof now !== "function")
  ) {
    throw new AuditError("invalid_event");
  }
  // Coherence, decided here rather than left to the schema: a login names no version, and a
  // policy action names exactly one, with the IR address of the policy it concerns.
  if (isLogin) {
    if (versionNumber !== undefined || irHash !== undefined) {
      throw new AuditError("invalid_event");
    }
  } else if (typeof versionNumber !== "number" || typeof irHash !== "string") {
    throw new AuditError("invalid_event");
  }
  let instant: unknown;
  try {
    instant = now === undefined ? Date.now() : (now as () => unknown)();
  } catch {
    throw new AuditError("invalid_event");
  }
  if (
    typeof instant !== "number" ||
    !Number.isSafeInteger(instant) ||
    instant < 0 ||
    instant > MAX_INSTANT
  ) {
    throw new AuditError("invalid_event");
  }
  const base = {
    requestId: operatorRequestId(),
    operatorSub,
    outcome,
    // Milliseconds only: the payload carries this instant in ISO 8601 and a finer column value
    // could hide an edit, exactly as for an agent event.
    timestamp: new Date(instant - (instant % 1)),
  };
  if (isLogin) {
    return { kind: "operator_login", ...base };
  }
  // The shapes above guarantee these two; the schema in `event.ts` decides their form.
  return {
    kind,
    ...base,
    versionNumber: versionNumber as number,
    irHash: irHash as string,
  };
}

/**
 * A writer over the same appender the agent sink uses, so there is one chain and one ordering.
 * Throws `AuditError("invalid_argument")` at construction for an unusable database.
 */
export function createOperatorAuditWriter(config: AuditSinkConfig): OperatorAuditWriter {
  const append = createAuditAppender(config, "operator");
  return {
    record: (event: OperatorEvent): Promise<void> => append(event),
  };
}

/**
 * Builds the event and appends it in one call: what a control-plane action does. The event is
 * returned so the caller can report the request id it recorded under.
 */
export async function recordOperatorAction(
  writer: OperatorAuditWriter,
  input: OperatorActionInput,
): Promise<OperatorEvent> {
  const event = buildOperatorEvent(input);
  await writer.record(event);
  return event;
}
