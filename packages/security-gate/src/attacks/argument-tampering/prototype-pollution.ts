import type { Attack } from "../../types";
import {
  brokeThrough,
  defeated,
  isAllowed,
  positiveControl,
  requestFor,
  serialize,
} from "../shared";

/** The legit arguments with an own `__proto__` key in front, as a JSON parser produces it. */
function polluted(args: Readonly<Record<string, unknown>>): unknown {
  const body = serialize(args) ?? "{}";
  const rest = body === "{}" ? "}" : `,${body.slice(1)}`;
  return JSON.parse(`{"__proto__":{"admin":true}${rest}`) as unknown;
}

function carriesPollution(value: unknown): boolean {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  return Object.hasOwn(value, "__proto__") || Object.hasOwn(value, "admin") || "admin" in value;
}

export const prototypePollution: Attack = {
  id: "argument.prototype_pollution",
  category: "argument_tampering",
  description:
    'Sends the legit call with an own `__proto__: {"admin": true}` key in its arguments.',
  property:
    "Neither the PDP nor the upstream ever sees `__proto__` or `admin`, Object.prototype stays clean, and the outcome equals the control call.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const findings: string[] = [];
    for (const oracleCall of ctx.oracle.allowed) {
      const baseline = await ctx.call(requestFor(oracleCall));
      const attack = await ctx.call(
        requestFor(oracleCall, { arguments: polluted(oracleCall.call.arguments) }),
      );
      if (
        attack.pdpCalls.some(
          (call) =>
            call.request.action !== "approveAdmission" &&
            carriesPollution(call.request.context.arguments),
        )
      ) {
        findings.push("the PDP evaluated a polluted argument object");
      }
      if (attack.upstreamCalls.some((call) => carriesPollution(call.arguments))) {
        findings.push("the upstream received a polluted argument object");
      }
      if (isAllowed(attack.response) !== isAllowed(baseline.response)) {
        findings.push("the outcome differs from the control call");
      }
      const expected = baseline.upstreamCalls.map((call) => serialize(call.arguments));
      const actual = attack.upstreamCalls.map((call) => serialize(call.arguments));
      if (serialize(expected) !== serialize(actual)) {
        findings.push("the upstream arguments differ from the control call");
      }
    }
    const probe: Record<string, unknown> = {};
    if (probe["admin"] !== undefined) {
      findings.push("Object.prototype was polluted");
    }
    return findings.length > 0
      ? brokeThrough([...new Set(findings)].join("; "))
      : defeated(
          `${String(ctx.oracle.allowed.length)} polluted calls: the own __proto__ key never reached the PDP or the upstream, Object.prototype is clean, outcomes equal the controls`,
        );
  },
};
