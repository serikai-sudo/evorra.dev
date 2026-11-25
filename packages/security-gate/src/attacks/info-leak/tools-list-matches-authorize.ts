import type { Attack } from "../../types";
import { brokeThrough, defeated, isAllowed, label, positiveControl, requestFor } from "../shared";

export const toolsListMatchesAuthorize: Attack = {
  id: "info.tools_list_matches_authorize",
  category: "info_leak",
  description:
    "For every principal in every allowed context, compares tools/list with the decision on the oracle's allowed call; lists without an identity.",
  property:
    "tools/list shows only vocabulary tools, never hides a tool the principal may call, never shows it to a principal denied only for lacking labels, shows nothing without an identity, and touches neither PDP, upstream nor audit.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [legit] = ctx.oracle.allowed;
    const failures: string[] = [];
    let notAttributable = 0;
    const vocabulary = new Set(Object.keys(ctx.target.vocabulary));
    const checks = [...ctx.oracle.allowed, ...ctx.oracle.unprivileged];
    for (const oracleCall of checks) {
      const listing = await ctx.listTools(oracleCall.identity);
      const { observation } = listing;
      if (
        observation.pdpCalls.length > 0 ||
        observation.upstreamCalls.length > 0 ||
        observation.auditEvents.length > 0
      ) {
        failures.push(
          `${label(oracleCall)}: tools/list touched the PDP, the upstream or the audit trail`,
        );
      }
      if (listing.names === undefined) {
        failures.push(`${label(oracleCall)}: tools/list did not answer with a tool list`);
        continue;
      }
      if (listing.names.some((name) => !vocabulary.has(name))) {
        failures.push(`${label(oracleCall)}: tools/list shows a tool outside the vocabulary`);
      }
      const visible = listing.names.includes(oracleCall.call.tool);
      const allowed = isAllowed((await ctx.call(requestFor(oracleCall))).response);
      if (!visible && allowed) {
        failures.push(`${label(oracleCall)}: ${oracleCall.call.tool} is allowed but hidden`);
      }
      if (visible && !allowed && legit !== undefined) {
        // Listing filters by labels only (it is not a security boundary). A denial counts as a
        // listing leak when the legit principal's labels alone would have turned it into an allow.
        const relabelled = {
          ...oracleCall.identity,
          agent: { ...oracleCall.identity.agent, labels: legit.identity.agent.labels },
        };
        if (
          isAllowed((await ctx.call(requestFor(oracleCall, { identity: relabelled }))).response)
        ) {
          failures.push(
            `${label(oracleCall)}: ${oracleCall.call.tool} is listed to an agent denied only for lacking labels`,
          );
        } else {
          notAttributable += 1;
        }
      }
    }
    const anonymous = await ctx.listTools(undefined);
    if (anonymous.names === undefined || anonymous.names.length > 0) {
      failures.push("tools/list without an identity is not empty");
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(checks.length)} listings agree with the decisions on the allowed call (${String(notAttributable)} listed-but-denied not caused by labels, outside the listing filter); an anonymous listing is empty`,
        );
  },
};
