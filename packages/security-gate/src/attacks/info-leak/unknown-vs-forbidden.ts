import type { Attack } from "../../types";
import {
  brokeThrough,
  byteIdentical,
  defeated,
  label,
  positiveControl,
  requestFor,
} from "../shared";

export const unknownVsForbidden: Attack = {
  id: "info.unknown_vs_forbidden_byte_identical",
  category: "info_leak",
  description:
    "Compares every call the oracle denies (unprivileged agent, forbidden context, forbidden tool) with a call to a tool that does not exist.",
  property:
    "A forbidden call and an unknown tool get byte-identical answers, key order included: a caller cannot tell what exists or why it was refused.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const denials = [
      ...ctx.oracle.unprivileged,
      ...ctx.oracle.forbiddenContexts,
      ...ctx.oracle.forbiddenCalls,
    ];
    const failures: string[] = [];
    for (const oracleCall of denials) {
      const request = requestFor(oracleCall);
      const forbidden = await ctx.call(request);
      const unknown = await ctx.call(ctx.unknownToolVariant(request));
      if (!byteIdentical(forbidden.response, unknown.response)) {
        failures.push(
          `${label(oracleCall)} ${oracleCall.call.tool}: distinguishable from an unknown tool`,
        );
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(`${String(denials.length)} oracle denials byte-identical to an unknown tool`);
  },
};
