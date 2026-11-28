import type { AuthzDecision, DiagnosticCode, ValidationResult } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import {
  configSchema,
  controlSchema,
  decisionSchema,
  DIAGNOSTIC_CODES,
  hasNoOwnProtoKey,
  inboundSchema,
  PROTOCOL_LIMITS,
  replySchema,
  validationResultSchema,
} from "./protocol";
import { NORTH_STAR_BUNDLE } from "./test-support/fixtures";

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const ALLOW: AuthzDecision = { decision: "allow", reasons: ["permit-0001"], errors: [] };
const DENY: AuthzDecision = {
  decision: "deny",
  reasons: [],
  errors: [
    { code: "unknown_entity", severity: "error", message: "resource missing", path: "resource" },
  ],
};
const VALID: ValidationResult = { valid: true, errors: [], warnings: [] };

describe("protocol: result shapes mirror the policy-engine contract", () => {
  it("accepts every decision the contract allows and lists every diagnostic code", () => {
    const codesComplete: Same<(typeof DIAGNOSTIC_CODES)[number], DiagnosticCode> = true;
    expect(codesComplete).toBe(true);
    expect(decisionSchema.safeParse(ALLOW).success).toBe(true);
    expect(decisionSchema.safeParse(DENY).success).toBe(true);
    expect(validationResultSchema.safeParse(VALID).success).toBe(true);
    for (const code of DIAGNOSTIC_CODES) {
      expect(
        decisionSchema.safeParse({
          ...DENY,
          errors: [{ code, severity: "error", message: "m", policyId: "p" }],
        }).success,
      ).toBe(true);
    }
  });

  it("rejects decisions outside the contract: extra keys, unknown codes, oversized lists", () => {
    const bad: unknown[] = [
      { ...ALLOW, extra: true },
      { decision: "maybe", reasons: [], errors: [] },
      { decision: "allow", reasons: [], errors: [], poisoned: true },
      { ...DENY, errors: [{ code: "made_up", severity: "error", message: "m" }] },
      { ...DENY, errors: [{ code: "engine_error", severity: "fatal", message: "m" }] },
      { ...DENY, errors: [{ code: "engine_error", severity: "error" }] },
      { ...ALLOW, reasons: Array.from({ length: PROTOCOL_LIMITS.maxReasons + 1 }, () => "p") },
      { ...ALLOW, reasons: ["x".repeat(PROTOCOL_LIMITS.maxReasonLength + 1)] },
      { ...ALLOW, reasons: [1] },
      null,
      "allow",
      [],
    ];
    for (const value of bad) {
      expect(decisionSchema.safeParse(value).success).toBe(false);
    }
    expect(validationResultSchema.safeParse({ valid: true, errors: [] }).success).toBe(false);
    expect(validationResultSchema.safeParse({ ...VALID, valid: "yes" }).success).toBe(false);
  });

  it("checks both directions of the worker protocol strictly", () => {
    expect(
      inboundSchema.safeParse({
        type: "authorize",
        seq: 1,
        request: {},
        bundle: { kind: "init", entities: [] },
      }).success,
    ).toBe(true);
    expect(
      inboundSchema.safeParse({
        type: "authorize",
        seq: 2,
        request: {},
        bundle: { kind: "inline", value: {} },
      }).success,
    ).toBe(true);
    expect(inboundSchema.safeParse({ type: "validate", seq: 3, bundle: {} }).success).toBe(true);
    for (const value of [
      { type: "authorize", request: {}, bundle: { kind: "init", entities: [] } },
      { type: "authorize", seq: 1.5, request: {}, bundle: { kind: "init", entities: [] } },
      { type: "authorize", seq: 1, request: {}, bundle: { kind: "other" } },
      { type: "authorize", seq: 1, request: {}, bundle: { kind: "init", entities: [] }, x: 1 },
      { type: "shutdown", seq: 1 },
      { type: "validate", seq: 1 },
    ]) {
      expect(inboundSchema.safeParse(value).success).toBe(false);
    }

    expect(
      replySchema.safeParse({ type: "decision", seq: 1, decision: ALLOW, poisoned: false }).success,
    ).toBe(true);
    expect(
      replySchema.safeParse({ type: "validation", seq: 1, result: VALID, poisoned: true }).success,
    ).toBe(true);
    for (const value of [
      { type: "decision", seq: 1, decision: ALLOW },
      { type: "decision", seq: "1", decision: ALLOW, poisoned: false },
      { type: "decision", seq: 1, decision: { decision: "maybe" }, poisoned: false },
      { type: "validation", seq: 1, result: ALLOW, poisoned: false },
      { type: "ready", seq: 1 },
      "garbage",
      undefined,
    ]) {
      expect(replySchema.safeParse(value).success).toBe(false);
    }

    expect(
      controlSchema.safeParse({
        type: "ready",
        info: { backend: "cedar", backendVersion: "4.15.0", languageVersion: "4.x" },
        validation: VALID,
      }).success,
    ).toBe(true);
    expect(
      controlSchema.safeParse({ type: "init_failed", reason: "engine_load_failed" }).success,
    ).toBe(true);
    expect(controlSchema.safeParse({ type: "init_failed", reason: "tired" }).success).toBe(false);
    expect(
      controlSchema.safeParse({
        type: "ready",
        info: { backend: "opa", backendVersion: "1", languageVersion: "1" },
        validation: VALID,
      }).success,
    ).toBe(false);
  });

  it("applies the configuration defaults and bounds and refuses an own __proto__ policy key", () => {
    const parsed = configSchema.parse({ bundle: NORTH_STAR_BUNDLE });
    expect(parsed).toEqual({
      bundle: NORTH_STAR_BUNDLE,
      authorizeTimeoutMs: 1_000,
      startupTimeoutMs: 15_000,
      maxConsecutiveFailures: 3,
      workerMemoryMb: 256,
      recoveryCooldownMs: 60_000,
    });
    const bad: Record<string, unknown>[] = [
      { bundle: NORTH_STAR_BUNDLE, authorizeTimeoutMs: 49 },
      { bundle: NORTH_STAR_BUNDLE, authorizeTimeoutMs: 60_001 },
      { bundle: NORTH_STAR_BUNDLE, authorizeTimeoutMs: 100.5 },
      { bundle: NORTH_STAR_BUNDLE, startupTimeoutMs: 999 },
      { bundle: NORTH_STAR_BUNDLE, maxConsecutiveFailures: 0 },
      { bundle: NORTH_STAR_BUNDLE, maxConsecutiveFailures: 21 },
      { bundle: NORTH_STAR_BUNDLE, workerMemoryMb: 63 },
      { bundle: NORTH_STAR_BUNDLE, workerMemoryMb: 4_097 },
      { bundle: NORTH_STAR_BUNDLE, recoveryCooldownMs: 4_999 },
      { bundle: NORTH_STAR_BUNDLE, recoveryCooldownMs: 3_600_001 },
      { bundle: NORTH_STAR_BUNDLE, recoveryCooldownMs: 10_000.5 },
      { bundle: NORTH_STAR_BUNDLE, unknown: 1 },
      { bundle: { policies: {} } },
      { bundle: { policies: { "bad id!": "permit (principal, action, resource);" }, schema: "" } },
      {
        bundle: {
          policies: { a: "x".repeat(PROTOCOL_LIMITS.maxPolicySourceLength + 1) },
          schema: "",
        },
      },
      {
        bundle: {
          policies: Object.fromEntries(
            Array.from({ length: PROTOCOL_LIMITS.maxPolicies + 1 }, (_, i) => [
              `p${String(i)}`,
              "permit (principal, action, resource);",
            ]),
          ),
          schema: "",
        },
      },
      {},
    ];
    for (const value of bad) {
      expect(configSchema.safeParse(value).success).toBe(false);
    }
    const polluted: Record<string, string> = {};
    Object.defineProperty(polluted, "__proto__", {
      value: "permit (principal, action, resource);",
      enumerable: true,
      configurable: true,
      writable: true,
    });
    expect(hasNoOwnProtoKey(polluted)).toBe(false);
    expect(hasNoOwnProtoKey({})).toBe(true);
    expect(configSchema.safeParse({ bundle: { policies: polluted, schema: "" } }).success).toBe(
      false,
    );
  });
});
