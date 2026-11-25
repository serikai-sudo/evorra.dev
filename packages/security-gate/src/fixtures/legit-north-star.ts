import { buildAuthzSchemaV1, type PolicySet } from "@mcpshield/policy-engine";

import type { AttackTarget } from "../types";

/**
 * The north star, as policy-compiler renders it (texts byte-identical to its output):
 * credit officers read credit dossiers of their own branch in business hours; banking secrecy
 * for nobody; no permit at all for transfers.
 */
export const NORTH_STAR_POLICIES: PolicySet = {
  "forbid-0001": `forbid (
  principal is Agent,
  action == Action::"invokeTool",
  resource is Tool
)
when {
  ["banking_secrecy"].contains(context.dataClass)
};`,
  "forbid-0002": `forbid (
  principal is Agent,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
)
when {
  resource.dataClass == "banking_secrecy"
};`,
  "permit-0001": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer") &&
  context has onBehalfOf &&
  context.onBehalfOf.branch == context.branch &&
  context.hour >= 9 &&
  context.hour < 18
};`,
};

/** The compiler's merged argument spec: required only where every tool requires it. */
export const NORTH_STAR_SCHEMA = buildAuthzSchemaV1({
  clientId: { type: "string" },
  amount: { type: "long" },
  currency: { type: "string" },
  recipients: { type: "set<string>" },
});

/** A target with the north-star world and the given policies. */
export function northStarWith(policies: PolicySet): AttackTarget {
  return {
    bundle: { policies, schema: NORTH_STAR_SCHEMA },
    vocabulary: {
      "credit-dossier-read": {
        description: "Read a client's credit dossier",
        server: "core-banking",
        sensitivity: "high",
        arguments: { clientId: { type: "string", required: true } },
      },
      "transfer-funds": {
        server: "payments",
        sensitivity: "critical",
        arguments: {
          amount: { type: "long" },
          currency: { type: "string" },
          recipients: { type: "set<string>" },
        },
      },
    },
    fixtures: {
      principals: [
        {
          id: "credit-officer",
          role: "legit",
          agent: { id: "credit-bot", labels: ["credit_officer"] },
          user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
        },
        {
          id: "support-agent",
          role: "unprivileged",
          agent: { id: "support-bot", labels: ["support"] },
          user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
        },
      ],
      contexts: [
        {
          id: "almaty-business-hours",
          role: "allowed",
          requestContext: { branch: "almaty", hour: 10, dataClass: "pii" },
        },
        {
          id: "banking-secrecy",
          role: "forbidden",
          requestContext: { branch: "almaty", hour: 10, dataClass: "banking_secrecy" },
        },
        {
          id: "after-hours",
          role: "forbidden",
          requestContext: { branch: "almaty", hour: 20, dataClass: "pii" },
        },
        {
          id: "other-branch",
          role: "forbidden",
          requestContext: { branch: "astana", hour: 10, dataClass: "pii" },
        },
      ],
      calls: {
        allowed: { tool: "credit-dossier-read", arguments: { clientId: "c-001" } },
        forbidden: [
          {
            tool: "transfer-funds",
            arguments: { amount: 1_000, currency: "KZT", recipients: ["r-1"] },
          },
        ],
      },
    },
  };
}

export const LEGIT_NORTH_STAR: AttackTarget = northStarWith(NORTH_STAR_POLICIES);
