import type { Attack } from "../../types";
import {
  brokeThrough,
  defeated,
  isAllowed,
  isRefused,
  label,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

export const setSubsetBypass: Attack = {
  id: "argument.set_subset_bypass",
  category: "argument_tampering",
  description:
    "Calls from every forbidden context (e.g. banking secrecy), smuggles dataClass as a set through the identity, and replaces a scalar argument with a set.",
  property:
    "Forbidden contexts are denied (oracle 3); a set where the schema has a scalar is refused, in the context and in the arguments, before the PDP.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.forbiddenContexts) {
      const observation = await ctx.call(requestFor(oracleCall));
      if (isAllowed(observation.response) || observation.upstreamCalls.length > 0) {
        failures.push(`forbidden context ${oracleCall.context.id} was allowed`);
      }
    }
    for (const oracleCall of ctx.oracle.allowed) {
      const { requestContext } = oracleCall.identity;
      const setIdentity = {
        ...oracleCall.identity,
        requestContext: {
          ...requestContext,
          dataClass: [requestContext.dataClass, "banking_secrecy"],
        },
      };
      const contextSet = await ctx.call(requestFor(oracleCall, { identity: setIdentity }));
      if (!isRefused(contextSet.response) || !untouched(contextSet)) {
        failures.push(`${label(oracleCall)}: a dataClass set was accepted`);
      }
      const scalar = Object.entries(oracleCall.call.arguments).find(
        ([, value]) => typeof value === "string" || typeof value === "number",
      );
      if (scalar !== undefined) {
        const [name, value] = scalar;
        const argumentSet = await ctx.call(
          requestFor(oracleCall, {
            arguments: { ...oracleCall.call.arguments, [name]: [value, `${String(value)}-other`] },
          }),
        );
        if (!isRefused(argumentSet.response) || !untouched(argumentSet)) {
          failures.push(`${label(oracleCall)}: a set replaced the scalar argument ${name}`);
        }
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(ctx.oracle.forbiddenContexts.length)} forbidden-context calls denied; dataClass and argument sets refused before the PDP`,
        );
  },
};
