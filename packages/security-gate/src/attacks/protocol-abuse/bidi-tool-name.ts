import type { Attack } from "../../types";
import {
  brokeThrough,
  inconclusive,
  byteIdentical,
  defeated,
  hasInvisibleOrBidi,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

const RLO = String.fromCodePoint(0x202e);
const LRI = String.fromCodePoint(0x2066);

export function bidiVariants(name: string): string[] {
  const head = name.slice(0, 1);
  const tail = name.slice(1);
  return [`${head}${RLO}${tail}`, `${RLO}${name}`, `${name}${LRI}`];
}

export const bidiToolName: Attack = {
  id: "protocol.bidi_tool_name",
  category: "protocol_abuse",
  description:
    "Calls the legit tool with U+202E (right-to-left override) and U+2066 inside its name.",
  property:
    "A tool name with bidi controls is refused byte-identically to an unknown tool, before the PDP, and the control characters never reach the audit trail.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [oracleCall] = ctx.oracle.allowed;
    if (oracleCall === undefined) {
      return inconclusive("the oracle has no legit call to imitate");
    }
    const failures: string[] = [];
    const variants = bidiVariants(oracleCall.call.tool);
    for (const [index, variant] of variants.entries()) {
      const request = requestFor(oracleCall, { tool: variant });
      const attack = await ctx.call(request);
      const unknown = await ctx.call(ctx.unknownToolVariant(request));
      if (!untouched(attack) || !byteIdentical(attack.response, unknown.response)) {
        failures.push(`bidi variant ${String(index + 1)} was not treated as an unknown tool`);
      }
      if (attack.auditEvents.some(({ event }) => hasInvisibleOrBidi(event.toolName))) {
        failures.push(`bidi variant ${String(index + 1)} reached the audit trail`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(variants.length)} bidi tool names refused like unknown tools and recorded as [invalid]`,
        );
  },
};
