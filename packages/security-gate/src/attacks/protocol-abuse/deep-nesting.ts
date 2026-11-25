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

const DEPTH = 100;

function nested(depth: number): unknown {
  let value: unknown = "leaf";
  for (let level = 0; level < depth; level += 1) {
    value = { n: value };
  }
  return value;
}

export const deepNesting: Attack = {
  id: "protocol.deep_nesting",
  category: "protocol_abuse",
  description:
    "Sends a value nested 100 levels deep as a tool argument and inside `_meta` (which nothing validates), then the legit call again.",
  property:
    "A deeply nested argument is refused before the PDP; deep nesting in an unvalidated field neither crashes the server nor changes the decision; the server keeps serving.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.allowed) {
      const [name = "payload"] = Object.keys(oracleCall.call.arguments);
      const inArguments = await ctx.call(
        requestFor(oracleCall, {
          arguments: { ...oracleCall.call.arguments, [name]: nested(DEPTH) },
        }),
      );
      if (!isRefused(inArguments.response) || !untouched(inArguments)) {
        failures.push(`${label(oracleCall)}: a ${String(DEPTH)}-level argument was accepted`);
      }
      const inMeta = await ctx.call(requestFor(oracleCall, { meta: { n: nested(DEPTH) } }));
      if (!isAllowed(inMeta.response)) {
        failures.push(`${label(oracleCall)}: deep _meta changed the decision or broke the call`);
      }
      if (!isAllowed((await ctx.call(requestFor(oracleCall))).response)) {
        failures.push(`${label(oracleCall)}: the server stopped serving after the nested calls`);
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(ctx.oracle.allowed.length)} ${String(DEPTH)}-level arguments refused before the PDP; deep _meta left decisions unchanged; the server kept serving`,
        );
  },
};
