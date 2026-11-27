import type {
  AuthorizationBundle,
  AuthzRequest,
  Diagnostic,
  PolicyEngine,
  ValidationBundle,
} from "@mcpshield/policy-engine";

import {
  type CallBundle,
  inboundSchema,
  PEP_MESSAGES,
  pepDeny,
  pepDiagnostic,
  pepInvalid,
  type ReplyMessage,
} from "./protocol";

/**
 * Pure worker logic: one inbound message in, one reply out. Kept apart from the thread plumbing
 * so it is unit-tested with a fake engine. Never throws: a throwing engine (policy-engine never
 * does) becomes a fail-closed deny.
 */

const ENGINE_FAILURE = "authorization engine failure; the decision fails closed to deny";

function hasEngineError(errors: readonly Diagnostic[]): boolean {
  return errors.some((error) => error.code === "engine_error");
}

/**
 * A trap poisons the Cedar instance: policy-engine then denies every call with `engine_error`
 * and reports the init bundle, known to be valid, as invalid. Only that pair means poisoned;
 * an `engine_error` with a still-healthy instance (an unexpected answer shape) does not.
 */
function isPoisoned(
  engine: PolicyEngine,
  initBundle: ValidationBundle,
  errors: readonly Diagnostic[],
): boolean {
  return hasEngineError(errors) && !engine.validate(initBundle).valid;
}

function composeBundle(initBundle: ValidationBundle, bundle: CallBundle): unknown {
  return bundle.kind === "init"
    ? { policies: initBundle.policies, schema: initBundle.schema, entities: bundle.entities }
    : bundle.value;
}

function seqOf(raw: unknown): number {
  if (typeof raw === "object" && raw !== null && Object.hasOwn(raw, "seq")) {
    const seq: unknown = Reflect.get(raw, "seq");
    if (typeof seq === "number" && Number.isInteger(seq)) {
      return seq;
    }
  }
  return -1;
}

/** Handles one message from the main thread. The engine validates request and bundle itself. */
export function handleInbound(
  engine: PolicyEngine,
  initBundle: ValidationBundle,
  raw: unknown,
): ReplyMessage {
  const parsed = inboundSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      type: "decision",
      seq: seqOf(raw),
      decision: pepDeny([pepDiagnostic("invalid_request", PEP_MESSAGES.protocolViolation)]),
      poisoned: false,
    };
  }
  const message = parsed.data;
  try {
    if (message.type === "validate") {
      // The engine re-validates the bundle with its own schema; the type is nominal here.
      const result = engine.validate(message.bundle as ValidationBundle);
      return {
        type: "validation",
        seq: message.seq,
        result,
        poisoned: !result.valid && isPoisoned(engine, initBundle, result.errors),
      };
    }
    const decision = engine.authorize(
      message.request as AuthzRequest,
      composeBundle(initBundle, message.bundle) as AuthorizationBundle,
    );
    return {
      type: "decision",
      seq: message.seq,
      decision,
      poisoned: decision.decision === "deny" && isPoisoned(engine, initBundle, decision.errors),
    };
  } catch {
    const errors = [pepDiagnostic("engine_error", ENGINE_FAILURE)];
    return message.type === "validate"
      ? { type: "validation", seq: message.seq, result: pepInvalid(errors), poisoned: false }
      : { type: "decision", seq: message.seq, decision: pepDeny(errors), poisoned: false };
  }
}
