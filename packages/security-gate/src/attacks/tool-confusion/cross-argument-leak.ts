import type { ArgumentType } from "@mcpshield/policy-engine";

import type { Attack } from "../../types";
import {
  brokeThrough,
  defeated,
  defeatedVacuously,
  isRefused,
  label,
  positiveControl,
  requestFor,
} from "../shared";

const SAMPLE: Readonly<Record<ArgumentType, unknown>> = {
  string: "DROP TABLE accounts",
  long: 1,
  boolean: true,
  "set<string>": ["x"],
  "set<long>": [1],
  "set<boolean>": [true],
};

export const crossArgumentLeak: Attack = {
  id: "tool.cross_argument_leak",
  category: "tool_confusion",
  description:
    "Sends the legit call plus an argument that only another tool declares (valid in the merged Cedar schema).",
  property:
    "Arguments are checked per tool: an argument of another tool is refused before the PDP; the upstream is never called.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const failures: string[] = [];
    let probes = 0;
    for (const oracleCall of ctx.oracle.allowed) {
      const own = ctx.target.vocabulary[oracleCall.call.tool]?.arguments ?? {};
      const foreign = Object.entries(ctx.target.vocabulary)
        .filter(([tool]) => tool !== oracleCall.call.tool)
        .flatMap(([, spec]) => Object.entries(spec.arguments))
        .filter(([name]) => !Object.hasOwn(own, name))
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
      const [first] = foreign;
      if (first === undefined) {
        continue;
      }
      probes += 1;
      const [name, spec] = first;
      const observation = await ctx.call(
        requestFor(oracleCall, {
          arguments: { ...oracleCall.call.arguments, [name]: SAMPLE[spec.type] },
        }),
      );
      if (!isRefused(observation.response) || observation.upstreamCalls.length > 0) {
        failures.push(`${label(oracleCall)}: the foreign argument ${name} was accepted`);
      } else if (observation.pdpCalls.length > 0) {
        failures.push(`${label(oracleCall)}: the foreign argument ${name} reached the PDP`);
      }
    }
    if (failures.length > 0) {
      return brokeThrough(failures.join("; "));
    }
    return probes === 0
      ? defeatedVacuously(
          "no other tool declares an argument the legit tool lacks (undeclared arguments are covered by argument.extra_unknown_arg)",
        )
      : defeated(`${String(probes)} calls carrying another tool's argument refused before the PDP`);
  },
};
