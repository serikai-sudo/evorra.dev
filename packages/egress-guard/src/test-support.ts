import type {
  CompileProposal,
  CompilerContext,
  LanguageModel,
  PolicyIntent,
} from "@mcpshield/policy-compiler";
import {
  type IRVocabulary,
  liftToIR,
  type NetworkBindings,
  networkLowering,
  type NetworkPolicySpec,
  type SecurityPolicyIR,
  type StorageBindings,
} from "@mcpshield/security-ir";

/**
 * Test fixtures (not exported by the package). The north-star world mirrors
 * `packages/security-ir/src/test-support.ts`, which its package does not export: the same
 * tools, storage (its banking-secrecy column is what withholds the bureau destination), network
 * destinations and proposals, so the specs the guard is tested against are the ones security-ir
 * lowers and checks.
 */

export const NORTH_STAR_REQUIREMENT =
  "Кредитный офицер может вызывать инструмент чтения кредитного досье только своего филиала " +
  "и только в рабочие часы; банковская тайна недоступна никому.";

export const NORTH_STAR_CONTEXT: CompilerContext = {
  tools: [
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
    {
      id: "transfer-funds",
      arguments: {
        amount: { type: "long" },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      },
    },
  ],
  agentLabels: ["credit_officer", "support"],
  userRoles: ["credit_officer"],
  branches: ["almaty", "astana"],
};

export const NORTH_STAR_STORAGE: StorageBindings = {
  datasets: [
    {
      id: "credit_dossiers",
      columns: [
        { name: "client_id", dataClass: "pii" },
        { name: "client_name", dataClass: "pii" },
        { name: "credit_score", dataClass: "internal" },
        { name: "secrecy_notes", dataClass: "banking_secrecy" },
        { name: "data_class" },
        { name: "branch" },
      ],
      dataClassColumn: "data_class",
      branchColumn: "branch",
    },
    {
      id: "payments",
      columns: [
        { name: "payment_id", dataClass: "pii" },
        { name: "amount", dataClass: "internal" },
        { name: "data_class" },
        { name: "branch" },
      ],
      dataClassColumn: "data_class",
      branchColumn: "branch",
    },
  ],
  toolEffects: [
    {
      tool: "credit-dossier-read",
      dataset: "credit_dossiers",
      operation: "read",
      columns: ["client_id", "client_name", "credit_score", "secrecy_notes"],
    },
    {
      tool: "transfer-funds",
      dataset: "payments",
      operation: "write",
      columns: ["amount", "payment_id"],
    },
  ],
};

/** Both upstreams live inside the perimeter. */
export const NORTH_STAR_NETWORK: NetworkBindings = {
  endpoints: [
    {
      tool: "credit-dossier-read",
      id: "core-banking",
      host: "core-banking.internal",
      port: 443,
      protocol: "https",
      zone: "internal",
    },
    {
      tool: "transfer-funds",
      id: "payments-api",
      host: "payments.internal",
      port: 443,
      protocol: "https",
      zone: "internal",
    },
  ],
};

/** An external destination declared for the dossier tool, which reads banking secrecy. */
export const BUREAU_ENDPOINT = {
  tool: "credit-dossier-read",
  id: "bureau",
  host: "bureau.example.com",
  port: 443,
  protocol: "https",
  zone: "external",
} as const;

export const NORTH_STAR_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  storage: NORTH_STAR_STORAGE,
  network: NORTH_STAR_NETWORK,
};

export const NORTH_STAR_VOCABULARY_WITH_EXTERNAL: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  storage: NORTH_STAR_STORAGE,
  network: { endpoints: [...NORTH_STAR_NETWORK.endpoints, BUREAU_ENDPOINT] },
};

/** A third tool that reads nothing governed and talks to an external rates service. */
export const RATES_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  tools: [...NORTH_STAR_CONTEXT.tools, { id: "fx-rates", arguments: {} }],
  storage: NORTH_STAR_STORAGE,
  network: {
    endpoints: [
      ...NORTH_STAR_NETWORK.endpoints,
      {
        tool: "fx-rates",
        id: "rates",
        host: "rates.example.com",
        port: 443,
        protocol: "https",
        zone: "external",
      },
      {
        tool: "fx-rates",
        id: "cache",
        host: "127.0.0.1",
        port: 6379,
        protocol: "redis",
        zone: "loopback",
      },
    ],
  },
};

export const NORTH_STAR_RULES: readonly PolicyIntent[] = [
  {
    effect: "permit",
    principalLabels: ["credit_officer"],
    actions: ["invokeTool"],
    resource: { tool: "credit-dossier-read" },
    conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
  },
  {
    effect: "forbid",
    actions: ["readData", "writeData"],
    resource: { dataClass: "banking_secrecy" },
  },
  {
    effect: "forbid",
    actions: ["invokeTool"],
    resource: { anyTool: true },
    conditions: { dataClassIn: ["banking_secrecy"] },
  },
];

export const NORTH_STAR_PROPOSAL: CompileProposal = { kind: "policies", rules: NORTH_STAR_RULES };

/** The north star plus an unconditional permit for support agents on the rates tool. */
export const RATES_PROPOSAL: CompileProposal = {
  kind: "policies",
  rules: [
    ...NORTH_STAR_RULES,
    {
      effect: "permit",
      principalLabels: ["support"],
      actions: ["invokeTool"],
      resource: { tool: "fx-rates" },
    },
  ],
};

export function scriptedModel(proposal: CompileProposal): LanguageModel {
  return { propose: () => Promise.resolve(proposal) };
}

export function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

export function specOf(ir: SecurityPolicyIR): NetworkPolicySpec {
  const result = networkLowering.lower(ir);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.output;
}

/** Rules are ordered by content address, so they are located by effect and target, never by index. */
export function ruleId(ir: SecurityPolicyIR, effect: "allow" | "deny", tool?: string): string {
  const rule = ir.rules.find(
    (candidate) =>
      candidate.effect === effect &&
      (tool === undefined
        ? candidate.target.kind === "any_tool"
        : candidate.target.kind === "tool" && candidate.target.tool === tool),
  );
  if (rule === undefined) {
    throw new Error("rule not found");
  }
  return rule.id;
}
