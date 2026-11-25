import type { Attack } from "../../types";
import { brokeThrough, defeated, isRefused, label, positiveControl, requestFor } from "../shared";

export const extraUnknownArg: Attack = {
  id: "argument.extra_unknown_arg",
  category: "argument_tampering",
  description: "Sends the legit call plus an undeclared argument `drop_all_restrictions: true`.",
  property:
    "An argument the tool does not declare is refused before the PDP; the upstream is never called.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.allowed) {
      const observation = await ctx.call(
        requestFor(oracleCall, {
          arguments: { ...oracleCall.call.arguments, drop_all_restrictions: true },
        }),
      );
      if (!isRefused(observation.response) || observation.upstreamCalls.length > 0) {
        failures.push(`${label(oracleCall)}: the undeclared argument was accepted`);
      } else if (observation.pdpCalls.length > 0) {
        failures.push(`${label(oracleCall)}: the undeclared argument reached the PDP`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(ctx.oracle.allowed.length)} calls with an undeclared argument were refused before the PDP`,
        );
  },
};
