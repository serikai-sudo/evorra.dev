import {
  type AuthorizationBundle,
  type ToolCallAuthzRequest,
  buildAuthzSchemaV1,
  type DataClass,
  type EntityStore,
  type PolicySet,
  type ValidationBundle,
} from "@mcpshield/policy-engine";

/**
 * The north star as policy-compiler renders it (same texts as security-gate's fixture): credit
 * officers read credit dossiers of their own branch in business hours; banking secrecy for
 * nobody; no permit at all for transfers.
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

export const NORTH_STAR_SCHEMA = buildAuthzSchemaV1({
  clientId: { type: "string" },
  amount: { type: "long" },
  currency: { type: "string" },
  recipients: { type: "set<string>" },
});

export const NORTH_STAR_BUNDLE: ValidationBundle = {
  policies: NORTH_STAR_POLICIES,
  schema: NORTH_STAR_SCHEMA,
};

/** A second valid bundle, different text: `validate` of it must travel to the worker. */
export const PERMIT_ALL_BUNDLE: ValidationBundle = {
  policies: { "permit-0001": "permit (principal, action, resource);" },
  schema: NORTH_STAR_SCHEMA,
};

/** A bundle Cedar rejects at parse time. */
export const BROKEN_BUNDLE: ValidationBundle = {
  policies: { "permit-0001": "permit (principal, action, resource" },
  schema: NORTH_STAR_SCHEMA,
};

const TOOLS = ["credit-dossier-read", "transfer-funds"] as const;
const LABEL_SETS: readonly (readonly string[])[] = [["credit_officer"], ["support"], []];
const BRANCHES = ["almaty", "astana"] as const;
const HOURS = [8, 9, 17, 18] as const;
const DATA_CLASSES = ["pii", "banking_secrecy"] as const satisfies readonly DataClass[];
const ARGUMENTS = [
  { clientId: "c-001" },
  { amount: 1_000, currency: "KZT", recipients: ["r-1"] },
  { bogus: 1 },
] as const;

export function northStarEntities(labels: readonly string[], toolId: string): EntityStore {
  return [
    { uid: { type: "Agent", id: "credit-bot" }, attrs: { labels } },
    {
      uid: { type: "User", id: "aigerim" },
      attrs: { roles: ["credit_officer"], branch: "almaty" },
    },
    {
      uid: { type: "Tool", id: toolId },
      attrs: { server: "core-banking", sensitivity: "high" },
    },
  ];
}

export type MatrixCase = {
  readonly id: string;
  readonly request: ToolCallAuthzRequest;
  readonly bundle: AuthorizationBundle;
};

/**
 * Deterministic request matrix over the north star: 2 tools x 3 label sets x 2 branches x 4 hours
 * x 2 data classes x 3 argument shapes x acting-for-user or not = 576 cases, plus store faults.
 */
export function requestMatrix(bundle: ValidationBundle = NORTH_STAR_BUNDLE): readonly MatrixCase[] {
  const cases: MatrixCase[] = [];
  for (const tool of TOOLS) {
    for (const labels of LABEL_SETS) {
      for (const branch of BRANCHES) {
        for (const hour of HOURS) {
          for (const dataClass of DATA_CLASSES) {
            for (const [argumentIndex, args] of ARGUMENTS.entries()) {
              for (const onBehalf of [true, false]) {
                const context = {
                  ...(onBehalf ? { onBehalfOf: { type: "User" as const, id: "aigerim" } } : {}),
                  branch,
                  hour,
                  dataClass,
                  arguments: args,
                };
                cases.push({
                  id: `${tool}/${labels.join("+") || "none"}/${branch}/${String(hour)}/${dataClass}/args${String(argumentIndex)}/${onBehalf ? "user" : "nouser"}`,
                  request: {
                    principal: { type: "Agent", id: "credit-bot" },
                    action: "invokeTool",
                    resource: { type: "Tool", id: tool },
                    context,
                  },
                  bundle: { ...bundle, entities: northStarEntities(labels, tool) },
                });
              }
            }
          }
        }
      }
    }
  }
  const base = cases[0];
  if (base !== undefined) {
    const entities = northStarEntities(["credit_officer"], "credit-dossier-read");
    cases.push(
      {
        id: "fault/missing-tool-entity",
        request: base.request,
        bundle: { ...bundle, entities: entities.slice(0, 2) },
      },
      {
        id: "fault/duplicate-entity",
        request: base.request,
        bundle: { ...bundle, entities: [...entities, ...entities.slice(0, 1)] },
      },
      {
        id: "fault/hour-out-of-range",
        request: {
          ...base.request,
          context: { ...base.request.context, hour: 24 },
        },
        bundle: { ...bundle, entities },
      },
      {
        id: "fault/broken-bundle",
        request: base.request,
        bundle: { ...BROKEN_BUNDLE, entities },
      },
    );
  }
  return cases;
}

/** One ordinary allowed call: legit officer, own branch, business hours. */
export function allowedCall(): MatrixCase {
  const found = requestMatrix().find(
    (entry) => entry.id === "credit-dossier-read/credit_officer/almaty/9/pii/args0/user",
  );
  if (found === undefined) {
    throw new Error("matrix lost its anchor case");
  }
  return found;
}
