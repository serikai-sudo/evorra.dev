/**
 * @mcpshield/policy-compiler — verifiable, deterministic compilation of policy intents into
 * Cedar. The language model only proposes; every proposal is checked against the vocabulary,
 * rendered deterministically and validated by @mcpshield/policy-engine before it leaves.
 * Deny-by-default: only explicitly requested permits are emitted; ambiguity yields questions.
 */
export { createPolicyCompiler } from "./compiler";
export {
  createOpenAiCompatibleModel,
  OpenAiCompatibleModelEnvSchema,
} from "./models/openai-compatible";
export type { OpenAiCompatibleModelEnv } from "./models/openai-compatible";
export type {
  ArgumentConstraint,
  CompileDiagnostic,
  CompileDiagnosticCode,
  CompileProposal,
  CompileResult,
  CompilerContext,
  IntentConditions,
  IntentResource,
  LanguageModel,
  PolicyCompiler,
  PolicyIntent,
  ToolDescriptor,
} from "./types";
