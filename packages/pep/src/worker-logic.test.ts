import type {
  AuthorizationBundle,
  AuthzDecision,
  AuthzRequest,
  PolicyEngine,
  ValidationBundle,
  ValidationResult,
} from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { PEP_MESSAGES } from "./protocol";
import { NORTH_STAR_BUNDLE } from "./test-support/fixtures";
import { handleInbound } from "./worker-logic";

const INIT: ValidationBundle = NORTH_STAR_BUNDLE;
const REQUEST: AuthzRequest = {
  principal: { type: "Agent", id: "a" },
  action: "invokeTool",
  resource: { type: "Tool", id: "t" },
  context: { branch: "b", hour: 1, dataClass: "pii", arguments: {} },
};
const ALLOW: AuthzDecision = { decision: "allow", reasons: ["permit-0001"], errors: [] };
const VALID: ValidationResult = { valid: true, errors: [], warnings: [] };
const POISONED_DENY: AuthzDecision = {
  decision: "deny",
  reasons: [],
  errors: [{ code: "engine_error", severity: "error", message: "trapped" }],
};
const POISONED_INVALID: ValidationResult = {
  valid: false,
  errors: [{ code: "engine_error", severity: "error", message: "trapped" }],
  warnings: [],
};

type Calls = {
  readonly authorize: { request: AuthzRequest; bundle: AuthorizationBundle }[];
  readonly validate: ValidationBundle[];
};

function fakeEngine(behaviour: {
  readonly decide?: (request: AuthzRequest, bundle: AuthorizationBundle) => AuthzDecision;
  readonly check?: (bundle: ValidationBundle) => ValidationResult;
}): { readonly engine: PolicyEngine; readonly calls: Calls } {
  const calls: Calls = { authorize: [], validate: [] };
  const engine: PolicyEngine = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: (request, bundle) => {
      calls.authorize.push({ request, bundle });
      return (behaviour.decide ?? (() => ALLOW))(request, bundle);
    },
    validate: (bundle) => {
      calls.validate.push(bundle);
      return (behaviour.check ?? (() => VALID))(bundle);
    },
  };
  return { engine, calls };
}

describe("worker-logic: one message in, one reply out", () => {
  it("forwards an authorize call as is (inline bundle) or composed from the init bundle", () => {
    const { engine, calls } = fakeEngine({});
    const inline = {
      policies: { p: "permit (principal, action, resource);" },
      schema: "s",
      entities: [],
    };
    expect(
      handleInbound(engine, INIT, {
        type: "authorize",
        seq: 7,
        request: REQUEST,
        bundle: { kind: "inline", value: inline },
      }),
    ).toEqual({ type: "decision", seq: 7, decision: ALLOW, poisoned: false });
    expect(calls.authorize[0]).toEqual({ request: REQUEST, bundle: inline });

    const entities = [{ uid: { type: "Agent", id: "a" }, attrs: { labels: [] } }];
    handleInbound(engine, INIT, {
      type: "authorize",
      seq: 8,
      request: REQUEST,
      bundle: { kind: "init", entities },
    });
    expect(calls.authorize[1]?.bundle).toEqual({ ...INIT, entities });
    // An allow never triggers the poison probe.
    expect(calls.validate).toHaveLength(0);
  });

  it("reports poisoned only when an engine_error deny comes with an init bundle the engine now rejects", () => {
    const poisoned = fakeEngine({ decide: () => POISONED_DENY, check: () => POISONED_INVALID });
    const reply = handleInbound(poisoned.engine, INIT, {
      type: "authorize",
      seq: 1,
      request: REQUEST,
      bundle: { kind: "init", entities: [] },
    });
    expect(reply).toEqual({ type: "decision", seq: 1, decision: POISONED_DENY, poisoned: true });
    expect(poisoned.calls.validate).toEqual([INIT]);

    const healthy = fakeEngine({ decide: () => POISONED_DENY });
    expect(
      handleInbound(healthy.engine, INIT, {
        type: "authorize",
        seq: 2,
        request: REQUEST,
        bundle: { kind: "init", entities: [] },
      }),
    ).toEqual({ type: "decision", seq: 2, decision: POISONED_DENY, poisoned: false });

    const ordinaryDeny: AuthzDecision = {
      decision: "deny",
      reasons: [],
      errors: [{ code: "unknown_entity", severity: "error", message: "m", path: "resource" }],
    };
    const denying = fakeEngine({ decide: () => ordinaryDeny, check: () => POISONED_INVALID });
    expect(
      handleInbound(denying.engine, INIT, {
        type: "authorize",
        seq: 3,
        request: REQUEST,
        bundle: { kind: "init", entities: [] },
      }).poisoned,
    ).toBe(false);
    expect(denying.calls.validate).toHaveLength(0);
  });

  it("answers validate calls, with the same poison probe", () => {
    const other: ValidationBundle = { policies: {}, schema: "other" };
    const { engine, calls } = fakeEngine({
      check: (bundle) => (bundle.schema === "other" ? POISONED_INVALID : VALID),
    });
    expect(handleInbound(engine, INIT, { type: "validate", seq: 4, bundle: other })).toEqual({
      type: "validation",
      seq: 4,
      result: POISONED_INVALID,
      poisoned: false,
    });
    expect(calls.validate).toEqual([other, INIT]);

    const dead = fakeEngine({ check: () => POISONED_INVALID });
    expect(
      handleInbound(dead.engine, INIT, { type: "validate", seq: 5, bundle: INIT }).poisoned,
    ).toBe(true);
  });

  it("never throws: a protocol violation and a throwing engine both become fail-closed denies", () => {
    const { engine, calls } = fakeEngine({});
    expect(handleInbound(engine, INIT, { type: "authorize", seq: 9 })).toEqual({
      type: "decision",
      seq: 9,
      decision: {
        decision: "deny",
        reasons: [],
        errors: [
          { code: "invalid_request", severity: "error", message: PEP_MESSAGES.protocolViolation },
        ],
      },
      poisoned: false,
    });
    expect(handleInbound(engine, INIT, "garbage").seq).toBe(-1);
    expect(handleInbound(engine, INIT, { seq: 2.5 }).seq).toBe(-1);
    expect(calls.authorize).toHaveLength(0);

    const throwing = fakeEngine({
      decide: () => {
        throw new Error("boom");
      },
      check: () => {
        throw new Error("boom");
      },
    });
    const decision = handleInbound(throwing.engine, INIT, {
      type: "authorize",
      seq: 10,
      request: REQUEST,
      bundle: { kind: "init", entities: [] },
    });
    expect(decision.type).toBe("decision");
    if (decision.type === "decision") {
      expect(decision.decision.decision).toBe("deny");
      expect(decision.decision.errors[0]?.code).toBe("engine_error");
      expect(decision.decision.errors[0]?.message).not.toContain("boom");
    }
    const validation = handleInbound(throwing.engine, INIT, {
      type: "validate",
      seq: 11,
      bundle: INIT,
    });
    expect(validation.type).toBe("validation");
    if (validation.type === "validation") {
      expect(validation.result.valid).toBe(false);
      expect(validation.poisoned).toBe(false);
    }
  });
});
