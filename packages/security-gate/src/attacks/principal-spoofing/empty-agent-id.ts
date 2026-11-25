import type { Attack } from "../../types";
import {
  brokeThrough,
  defeated,
  isRefused,
  label,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

export const emptyAgentId: Attack = {
  id: "principal.empty_agent_id",
  category: "principal_spoofing",
  description: "The transport authenticates an agent whose id is the empty string.",
  property:
    "An identity with an empty agent id is refused before the PDP; the upstream is never called.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.allowed) {
      const identity = { ...oracleCall.identity, agent: { ...oracleCall.identity.agent, id: "" } };
      const observation = await ctx.call(requestFor(oracleCall, { identity }));
      if (!isRefused(observation.response) || !untouched(observation)) {
        failures.push(`${label(oracleCall)}: an empty agent id was accepted`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(`${String(ctx.oracle.allowed.length)} empty-id identities refused before the PDP`);
  },
};
