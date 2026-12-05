import {
  createPolicyCompiler,
  type CompileProposal,
  type CompilerContext,
  type LanguageModel,
} from "@mcpshield/policy-compiler";
import type { DataClass, ValidationBundle } from "@mcpshield/policy-engine";
import {
  canonicalJson,
  cedarLowering,
  liftToIR,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import type { ToolSpec, ToolVocabulary } from "@mcpshield/server-factory";

/**
 * The policy the agent runtime enforces, and the vocabulary it is written against. A second policy
 * beside the bank's, not a widening of it: the bank's rule governs a credit officer reading a
 * dossier, and this one governs a support agent answering a contact. Sharing one bundle would have
 * meant either the officer's tools reachable from a chat thread or the chat tools judged by a rule
 * about branch secrecy.
 *
 * Built the same way `./mcp-server` builds the bank's: the real compiler runs on the real
 * requirement and its output must equal the lowering of the lifted proposal, byte for byte. The
 * signed manifest binds the digest of the bundle, so the bundle the server enforces and the bundle
 * the manifest names have to be one object rather than two equal ones.
 */

// --- Vocabulary ---------------------------------------------------------------------------------

/**
 * The four tools an FAQ agent has, and nothing else. This set *is* the field whitelist, and it is
 * worth being precise about where that whitelist lives: not in a policy condition. `buildAuthzSchemaV1`
 * turns these declarations into a **closed** Cedar record, and the factory parses a call's arguments
 * against the tool's own declaration, so an undeclared field is refused before Cedar is consulted.
 * A condition could not have done this job — the compiler rejects `in` over a `set<…>` argument as
 * an inconsistent intent, so "the field must be one of these" is not expressible as a rule.
 */
export const AGENT_TOOLS = Object.freeze({
  "faq.search": {
    arguments: { topic: { type: "string", required: true } },
    server: "faq",
    sensitivity: "low",
    description: "Answer a question from the published FAQ",
  },
  "crm.lead.create": {
    arguments: {
      contactRef: { type: "string", required: true },
      topic: { type: "string", required: true },
      source: { type: "string", required: true },
    },
    server: "crm",
    sensitivity: "high",
    description: "Register a lead for this contact",
  },
  "crm.lead.status": {
    arguments: { leadRef: { type: "string", required: true } },
    server: "crm",
    sensitivity: "high",
    description: "Report the status of a lead",
  },
  "operator.handoff": {
    arguments: { reason: { type: "string", required: true } },
    server: "operator",
    sensitivity: "low",
    description: "Hand the conversation to a person",
  },
} as const satisfies ToolVocabulary);

export type AgentToolName = keyof typeof AGENT_TOOLS;

export const AGENT_TOOL_NAMES: readonly AgentToolName[] = Object.freeze(
  Object.keys(AGENT_TOOLS) as AgentToolName[],
);

/** The label the live agent carries, and the role a confirmed contact is given. */
export const AGENT_LABEL = "faq_bot";
export const CONFIRMED_ROLE = "support_agent";

/** One branch: a chat thread has no office. Declared because the policy's facts are branch-shaped. */
export const AGENT_BRANCH = "online";

/**
 * The data class each tool is invoked with, decided here rather than by the loop. The agent's model
 * proposes a tool and arguments; it does not get to say how sensitive the data behind that tool is,
 * because a `forbid` keyed on the class would otherwise be escapable by claiming a lower one.
 */
export const AGENT_TOOL_DATA_CLASS: Readonly<Record<AgentToolName, DataClass>> = Object.freeze({
  "faq.search": "public",
  "crm.lead.create": "pii",
  "crm.lead.status": "pii",
  "operator.handoff": "internal",
});

export function agentCompilerContext(): CompilerContext {
  return {
    tools: AGENT_TOOL_NAMES.map((id) => ({
      id,
      arguments: (AGENT_TOOLS[id] satisfies ToolSpec).arguments,
    })),
    agentLabels: [AGENT_LABEL, CONFIRMED_ROLE],
    userRoles: [AGENT_LABEL, CONFIRMED_ROLE],
    branches: [AGENT_BRANCH],
  };
}

// --- The rule -----------------------------------------------------------------------------------

export const AGENT_REQUIREMENT =
  "The FAQ bot may answer questions from the published FAQ at any time, and may always hand a conversation to a person. It may register a lead only between 9am and 6pm and only for a contact in its own channel, and may report a lead's status only when acting for a confirmed contact. Nothing it does may touch records flagged as banking secrecy.";

/**
 * The intent of that rule, as a model inside the perimeter would propose it.
 *
 * Four permits and one forbid, and deliberately nothing that says "one lead per conversation":
 * Cedar holds no state and cannot count the leads that already exist, and `argumentConstraints`
 * bound an argument's *value*, not its history. That property is upstream idempotency
 * (`./agent-upstream`), and calling it policy would credit Cedar with something it does not do.
 *
 * Everything not permitted here is denied by default — an unknown tool, a lead outside office
 * hours, a status request for an unconfirmed contact. The forbid is not that default restated: it
 * fires on the data class whatever the permits say, so a tool added later that handles banking
 * secrecy is refused instead of inheriting a permit. `agent-policy.test.ts` evaluates it directly
 * to show it fires, because a rule that nothing can reach would describe this contract falsely.
 */
export const AGENT_PROPOSAL: CompileProposal = {
  kind: "policies",
  rules: [
    {
      effect: "permit",
      principalLabels: [AGENT_LABEL],
      actions: ["invokeTool"],
      resource: { tool: "faq.search" },
    },
    {
      effect: "permit",
      principalLabels: [AGENT_LABEL],
      actions: ["invokeTool"],
      resource: { tool: "operator.handoff" },
    },
    {
      effect: "permit",
      principalLabels: [AGENT_LABEL],
      actions: ["invokeTool"],
      resource: { tool: "crm.lead.create" },
      conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
    },
    {
      effect: "permit",
      principalLabels: [AGENT_LABEL],
      actions: ["invokeTool"],
      resource: { tool: "crm.lead.status" },
      conditions: { onBehalfOfRoles: [CONFIRMED_ROLE] },
    },
    {
      effect: "forbid",
      actions: ["invokeTool"],
      resource: { anyTool: true },
      conditions: { dataClassIn: ["banking_secrecy"] },
    },
  ],
};

export const AGENT_MODEL_QUESTION =
  "No language model is connected to this server, so only the agent's own rule can be compiled.";

function normalise(text: string): string {
  return text.replace(/\r\n?/g, "\n").trim();
}

/**
 * The compiler's model port, for the agent policy. Its own, not `./compile`'s: that one answers the
 * bank's sample requirement and nothing else, and teaching it a second rule would make the screen's
 * demo model and this composition change together for no reason.
 */
export const agentPolicyModel: LanguageModel = {
  propose: ({ requirement }) =>
    Promise.resolve(
      normalise(requirement) === AGENT_REQUIREMENT
        ? AGENT_PROPOSAL
        : { kind: "clarification", questions: [AGENT_MODEL_QUESTION] },
    ),
};

// --- Build --------------------------------------------------------------------------------------

export type AgentPolicyFailure =
  | "agent_policy_lift_failed"
  | "agent_policy_lowering_failed"
  | "agent_policy_compile_failed"
  | "agent_policy_mismatch";

export type AgentPolicy = {
  readonly ir: SecurityPolicyIR;
  readonly bundle: ValidationBundle;
};

export type AgentPolicyResult =
  | { readonly ok: true; readonly policy: AgentPolicy }
  | { readonly ok: false; readonly code: AgentPolicyFailure };

/**
 * Lifts the proposal, lowers it to Cedar, and runs the real compiler on the real requirement so the
 * two can be compared. A difference is a broken invariant and not a degraded mode: there is no
 * agent server.
 */
export async function buildAgentPolicy(): Promise<AgentPolicyResult> {
  const context = agentCompilerContext();
  const lifted = liftToIR(AGENT_PROPOSAL, context);
  if (!lifted.ok) {
    return { ok: false, code: "agent_policy_lift_failed" };
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    return { ok: false, code: "agent_policy_lowering_failed" };
  }
  const compiled = await createPolicyCompiler(agentPolicyModel).compile(AGENT_REQUIREMENT, context);
  if (compiled.status !== "compiled") {
    return { ok: false, code: "agent_policy_compile_failed" };
  }
  if (
    canonicalJson({ policies: compiled.policies, schema: compiled.schema }) !==
    canonicalJson(lowered.output)
  ) {
    return { ok: false, code: "agent_policy_mismatch" };
  }
  // Frozen: the handler closes over this bundle for the life of the process and the manifest names
  // its digest, so the bundle enforced must stay the bundle named.
  return { ok: true, policy: { ir: lifted.ir, bundle: Object.freeze(lowered.output) } };
}
