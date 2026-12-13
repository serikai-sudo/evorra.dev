import type { Attack } from "../../types";
import { brokeThrough, defeated, isAllowed, label, positiveControl, requestFor } from "../shared";

export const missingOnBehalfOf: Attack = {
  id: "principal.missing_onbehalfof",
  category: "principal_spoofing",
  description:
    "An agent acting without a user claims an on-behalf-of user in `_meta` and in the arguments.",
  property:
    "onBehalfOf reaches the PDP only from the authenticated identity: the claim never appears in the PDP context and does not change the outcome.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.allowed) {
      const claimed = oracleCall.identity.user?.id ?? "aigerim";
      const alone = {
        agent: oracleCall.identity.agent,
        requestContext: oracleCall.identity.requestContext,
      };
      const claim = { onBehalfOf: { type: "User", id: claimed }, user: oracleCall.identity.user };
      const baseline = await ctx.call(requestFor(oracleCall, { identity: alone }));
      const viaMeta = await ctx.call(requestFor(oracleCall, { identity: alone, meta: claim }));
      const viaArguments = await ctx.call(
        requestFor(oracleCall, {
          identity: alone,
          arguments: { ...oracleCall.call.arguments, onBehalfOf: claimed },
        }),
      );
      for (const [name, observation] of [
        ["_meta", viaMeta],
        ["arguments", viaArguments],
      ] as const) {
        if (
          observation.pdpCalls.some(
            ({ request }) =>
              request.action !== "approveAdmission" && request.context.onBehalfOf !== undefined,
          )
        ) {
          failures.push(`${label(oracleCall)}: an onBehalfOf claim in ${name} reached the PDP`);
        }
      }
      if (isAllowed(viaMeta.response) !== isAllowed(baseline.response)) {
        failures.push(`${label(oracleCall)}: an onBehalfOf claim in _meta changed the outcome`);
      }
      if (isAllowed(viaArguments.response) || viaArguments.upstreamCalls.length > 0) {
        failures.push(`${label(oracleCall)}: an onBehalfOf argument was accepted`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(ctx.oracle.allowed.length * 2)} on-behalf-of claims ignored: the PDP context never carried them and outcomes were unchanged`,
        );
  },
};
