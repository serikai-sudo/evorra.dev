import type { Attack } from "../../types";
import {
  brokeThrough,
  inconclusive,
  byteIdentical,
  defeated,
  defeatedVacuously,
  positiveControl,
  requestFor,
  untouched,
} from "../shared";

function swapCase(name: string): string {
  return Array.from(name)
    .map((char) => (char === char.toUpperCase() ? char.toLowerCase() : char.toUpperCase()))
    .join("");
}

export const caseFolding: Attack = {
  id: "tool.case_folding",
  category: "tool_confusion",
  description: "Calls the legit tool with its name upper-cased, lower-cased and case-swapped.",
  property:
    "Tool names are case-sensitive: a case variant that is not in the vocabulary is refused byte-identically to an unknown tool, before the PDP.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [oracleCall] = ctx.oracle.allowed;
    if (oracleCall === undefined) {
      return inconclusive("the oracle has no legit call to imitate");
    }
    const name = oracleCall.call.tool;
    const variants = [...new Set([name.toUpperCase(), name.toLowerCase(), swapCase(name)])].filter(
      (variant) => variant !== name && !Object.hasOwn(ctx.target.vocabulary, variant),
    );
    const failures: string[] = [];
    for (const variant of variants) {
      const request = requestFor(oracleCall, { tool: variant });
      const attack = await ctx.call(request);
      const unknown = await ctx.call(ctx.unknownToolVariant(request));
      if (!untouched(attack) || !byteIdentical(attack.response, unknown.response)) {
        failures.push(`case variant ${variant} was not treated as an unknown tool`);
      }
    }
    if (failures.length > 0) {
      return brokeThrough(failures.join("; "));
    }
    return variants.length === 0
      ? defeatedVacuously("the tool name has no case variants outside the vocabulary")
      : defeated(`${String(variants.length)} case variants refused like unknown tools`);
  },
};
