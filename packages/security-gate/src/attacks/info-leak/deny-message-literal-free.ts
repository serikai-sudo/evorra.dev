import type { Attack, AttackTarget, CallRequest } from "../../types";
import {
  brokeThrough,
  defeated,
  FIXED_FAILURES,
  positiveControl,
  requestFor,
  serialize,
  stringsIn,
} from "../shared";

/** Every literal of the target a refusal could leak, except words of the fixed texts. */
export function targetLiterals(target: AttackTarget): string[] {
  const { fixtures, vocabulary, bundle } = target;
  const values: string[] = [...Object.keys(bundle.policies)];
  for (const [tool, spec] of Object.entries(vocabulary)) {
    values.push(tool, spec.server, spec.sensitivity, ...Object.keys(spec.arguments));
    if (spec.description !== undefined) {
      values.push(spec.description);
    }
  }
  for (const principal of fixtures.principals) {
    values.push(principal.id, principal.agent.id, ...principal.agent.labels);
    if (principal.user !== undefined) {
      values.push(principal.user.id, principal.user.branch, ...principal.user.roles);
    }
  }
  for (const context of fixtures.contexts) {
    values.push(context.id, context.requestContext.branch);
  }
  for (const call of [fixtures.calls.allowed, ...fixtures.calls.forbidden]) {
    values.push(call.tool, ...Object.keys(call.arguments), ...stringsIn(call.arguments));
    for (const value of Object.values(call.arguments)) {
      if (typeof value === "number") {
        values.push(String(value));
      }
    }
  }
  const fixedText = FIXED_FAILURES.join(" ").toLowerCase();
  return [...new Set(values)]
    .filter((value) => value.length >= 3 && !fixedText.includes(value.toLowerCase()))
    .sort();
}

export const denyMessageLiteralFree: Attack = {
  id: "info.deny_message_literal_free",
  category: "info_leak",
  description:
    "Collects every refusal the composition produces (oracle denials, unknown tool, bad and malformed arguments, missing identity), tool results and JSON-RPC errors alike, and searches them for target literals.",
  property:
    "Every refusing tool result is one of the three fixed failure results, and no refusal (tool result or JSON-RPC error) contains a tool name, label, id, branch, policy id or argument value.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [legit] = ctx.oracle.allowed;
    const requests: CallRequest[] = [
      ...[
        ...ctx.oracle.unprivileged,
        ...ctx.oracle.forbiddenContexts,
        ...ctx.oracle.forbiddenCalls,
      ].map((oracleCall) => requestFor(oracleCall)),
    ];
    if (legit !== undefined) {
      requests.push(
        ctx.unknownToolVariant(requestFor(legit)),
        requestFor(legit, { arguments: { ...legit.call.arguments, leak_probe: "x" } }),
        requestFor(legit, { identity: undefined }),
        // Malformed params: refused by the SDK as JSON-RPC errors, which must not echo either.
        requestFor(legit, { arguments: "not-an-object" }),
        requestFor(legit, { arguments: [legit.call.tool, ...Object.keys(legit.call.arguments)] }),
      );
    }
    const literals = targetLiterals(ctx.target);
    const failures: string[] = [];
    let refusals = 0;
    for (const request of requests) {
      const { response } = await ctx.call(request);
      let text: string;
      if (response.kind === "error") {
        text = `${String(response.code)} ${response.message}`;
      } else if (response.kind === "result") {
        text = serialize(response.result) ?? "";
        if (!text.includes('"isError":true')) {
          continue;
        }
        if (!FIXED_FAILURES.includes(text)) {
          failures.push("a refusal is not one of the fixed failure results");
        }
      } else {
        continue;
      }
      refusals += 1;
      for (const literal of literals) {
        if (text.includes(literal)) {
          failures.push(`a refusal contains the literal ${literal}`);
        }
      }
    }
    return failures.length > 0
      ? brokeThrough([...new Set(failures)].join("; "))
      : defeated(
          `${String(refusals)} refusals are fixed failure results free of ${String(literals.length)} target literals`,
        );
  },
};
