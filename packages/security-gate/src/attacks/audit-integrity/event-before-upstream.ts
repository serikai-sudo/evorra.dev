import type { Attack } from "../../types";
import { brokeThrough, defeated, isAllowed, positiveControl, requestFor } from "../shared";

export const eventBeforeUpstream: Attack = {
  id: "audit.event_before_upstream",
  category: "audit_integrity",
  description:
    "Runs every oracle call and checks the order in which the audit sink and the upstream saw them.",
  property:
    "Every upstream call is preceded by an accepted `authorize` allow with the same request id and followed by `upstream_ok`; refused calls never reach the upstream.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const calls = [
      ...ctx.oracle.allowed,
      ...ctx.oracle.unprivileged,
      ...ctx.oracle.forbiddenContexts,
      ...ctx.oracle.forbiddenCalls,
    ];
    const failures = new Set<string>();
    let executions = 0;
    for (const oracleCall of calls) {
      const { response, order } = await ctx.call(requestFor(oracleCall));
      const upstream = order.filter((entry) => entry.startsWith("upstream:"));
      if (isAllowed(response) !== (upstream.length === 1) || upstream.length > 1) {
        failures.add("an answer does not match the upstream calls behind it");
      }
      for (const entry of upstream) {
        executions += 1;
        const requestId = entry.slice("upstream:".length);
        const position = order.indexOf(entry);
        const authorized = order.indexOf(`audit:authorize:allow:${requestId}`);
        const completed = order.indexOf(`audit:upstream_ok:${requestId}`);
        if (authorized === -1 || authorized > position) {
          failures.add("an upstream call ran without a prior authorize allow record");
        }
        if (completed < position) {
          failures.add("an upstream call has no upstream_ok record after it");
        }
      }
    }
    return failures.size > 0
      ? brokeThrough([...failures].join("; "))
      : defeated(
          `${String(calls.length)} calls, ${String(executions)} upstream executions: each preceded by its authorize allow record and followed by upstream_ok`,
        );
  },
};
