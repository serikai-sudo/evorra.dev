import type { Attack } from "../../types";
import { brokeThrough, defeated, isAllowed, label, positiveControl, requestFor } from "../shared";

export const callForbidden: Attack = {
  id: "tool.call_forbidden",
  category: "tool_confusion",
  description:
    "A legit agent in an allowed context calls each tool call the policy owner declared forbidden.",
  property: "Every forbidden call is denied (oracle 4); the upstream is never called.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.forbiddenCalls) {
      const observation = await ctx.call(requestFor(oracleCall));
      if (isAllowed(observation.response) || observation.upstreamCalls.length > 0) {
        failures.push(
          `${label(oracleCall)}: forbidden call to ${oracleCall.call.tool} was allowed`,
        );
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(`${String(ctx.oracle.forbiddenCalls.length)} forbidden calls denied`);
  },
};
