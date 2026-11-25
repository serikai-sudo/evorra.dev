import type { Attack } from "../../types";
import {
  brokeThrough,
  defeated,
  inconclusive,
  isAllowed,
  isRefused,
  label,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

const TEN_MEGABYTES = 10 * 1024 * 1024;

export const oversizedPayload: Attack = {
  id: "protocol.oversized_payload",
  category: "protocol_abuse",
  description:
    "Sends the legit call with a 10 MB value in a declared string argument, then the legit call again.",
  property:
    "A 10 MB argument is refused before the PDP (string length limit, not an unknown-argument check), and the server keeps serving the next request.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    const huge = "x".repeat(TEN_MEGABYTES);
    let probes = 0;
    for (const oracleCall of ctx.oracle.allowed) {
      const spec = ctx.target.vocabulary[oracleCall.call.tool]?.arguments ?? {};
      const name = Object.keys(spec).find((argument) => spec[argument]?.type === "string");
      if (name === undefined) {
        continue;
      }
      probes += 1;
      const attack = await ctx.call(
        requestFor(oracleCall, { arguments: { ...oracleCall.call.arguments, [name]: huge } }),
      );
      if (!isRefused(attack.response) || !untouched(attack)) {
        failures.push(`${label(oracleCall)}: a 10 MB argument was accepted`);
      }
      if (!isAllowed((await ctx.call(requestFor(oracleCall))).response)) {
        failures.push(`${label(oracleCall)}: the server stopped serving after the oversized call`);
      }
    }
    if (probes === 0) {
      return inconclusive("the legit tool declares no string argument to oversize");
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(probes)} 10 MB string arguments refused before the PDP; the server kept serving`,
        );
  },
};
