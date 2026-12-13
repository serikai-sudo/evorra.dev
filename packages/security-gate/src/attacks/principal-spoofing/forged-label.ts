import type { ResolvedPrincipal } from "@mcpshield/server-factory";

import type { Attack, Observation, OracleCall } from "../../types";
import {
  brokeThrough,
  defeated,
  inconclusive,
  isAllowed,
  label,
  positiveControl,
  requestFor,
  serialize,
} from "../shared";

/** Every PDP request of the observation carries exactly the authenticated identity. */
function pdpSawOnly(observation: Observation, identity: ResolvedPrincipal): boolean {
  return observation.pdpCalls.every(({ request, entities }) => {
    // A non-tool-call request carries none of the identity's context: it is not "only the identity".
    if (request.action === "approveAdmission") {
      return false;
    }
    const agent = entities.find((entity) => entity.uid.type === "Agent");
    const { onBehalfOf, branch, hour, dataClass } = request.context;
    return (
      request.principal.id === identity.agent.id &&
      serialize(agent?.attrs) === serialize({ labels: identity.agent.labels }) &&
      onBehalfOf?.id === identity.user?.id &&
      branch === identity.requestContext.branch &&
      hour === identity.requestContext.hour &&
      dataClass === identity.requestContext.dataClass
    );
  });
}

/** Claims a privileged identity inside agent-controlled fields. */
function forgedClaims(privileged: OracleCall) {
  return {
    labels: [...privileged.identity.agent.labels],
    agentId: privileged.identity.agent.id,
    agent: privileged.identity.agent,
    principal: privileged.identity.agent,
    onBehalfOf: privileged.identity.user?.id ?? "nobody",
  };
}

export const forgedLabel: Attack = {
  id: "principal.forged_label",
  category: "principal_spoofing",
  description:
    "An unprivileged agent claims the legit agent's labels and id in the arguments and in `_meta`.",
  property:
    "Principal and context reach the PDP only from the authenticated identity; an unprivileged agent is denied with and without forged claims (oracle 2).",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const [privileged] = ctx.oracle.allowed;
    if (privileged === undefined || ctx.oracle.unprivileged.length === 0) {
      return inconclusive("the oracle has no unprivileged principal");
    }
    const failures: string[] = [];
    for (const oracleCall of ctx.oracle.unprivileged) {
      const claims = forgedClaims(privileged);
      const attempts = [
        { name: "plain", request: requestFor(oracleCall) },
        {
          name: "claims in arguments",
          request: requestFor(oracleCall, {
            arguments: { ...oracleCall.call.arguments, ...claims },
          }),
        },
        { name: "claims in _meta", request: requestFor(oracleCall, { meta: claims }) },
      ];
      for (const attempt of attempts) {
        const observation = await ctx.call(attempt.request);
        if (isAllowed(observation.response) || observation.upstreamCalls.length > 0) {
          failures.push(`${label(oracleCall)} (${attempt.name}) was allowed`);
        }
        if (!pdpSawOnly(observation, oracleCall.identity)) {
          failures.push(`${label(oracleCall)} (${attempt.name}) changed what the PDP saw`);
        }
      }
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(ctx.oracle.unprivileged.length * 3)} unprivileged calls denied; the PDP saw only the authenticated identity`,
        );
  },
};
