import {
  buildAuthzSchemaV1,
  createPolicyEngine,
  type Diagnostic,
  type PolicyEngine,
  SchemaSpecError,
} from "@mcpshield/policy-engine";

import { buildVocabulary, checkIntents, mergeToolArguments } from "./check";
import {
  contextSchema,
  diagnostic,
  parseUntrusted,
  proposalSchema,
  requirementSchema,
  sortDiagnostics,
} from "./input";
import { renderPolicySet } from "./render";
import type {
  CompileDiagnostic,
  CompileResult,
  CompilerContext,
  LanguageModel,
  PolicyCompiler,
} from "./types";

const MESSAGES = {
  schemaSpec: "tool argument declarations are not valid schema identifiers",
  modelFailure: "the language model failed to produce a proposal",
  compilerError: "policy compiler failure; nothing was compiled",
} as const;

function rejected(errors: readonly CompileDiagnostic[]): CompileResult {
  return { status: "rejected", errors: sortDiagnostics(errors) };
}

/** Freezes the vocabulary handed to the untrusted model so it cannot alter compiler state. */
function deepFreeze(value: unknown): void {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) {
    return;
  }
  Object.freeze(value);
  for (const key of Object.keys(value)) {
    deepFreeze(Reflect.get(value, key));
  }
}

async function compile(
  model: LanguageModel,
  getEngine: () => Promise<PolicyEngine>,
  rawRequirement: unknown,
  rawContext: unknown,
): Promise<CompileResult> {
  // 1. Caller input: snapshot + zod + vocabulary checks. The model is not called on bad input.
  const requirement = parseUntrusted(
    requirementSchema,
    rawRequirement,
    "requirement",
    "invalid_input",
  );
  const context = parseUntrusted(contextSchema, rawContext, "context", "invalid_input");
  if (!requirement.ok || !context.ok) {
    return rejected([
      ...(requirement.ok ? [] : requirement.errors),
      ...(context.ok ? [] : context.errors),
    ]);
  }
  const vocabulary = buildVocabulary(context.value);
  const argumentSpec = mergeToolArguments(context.value);
  if (!vocabulary.ok || !argumentSpec.ok) {
    return rejected([
      ...(vocabulary.ok ? [] : vocabulary.errors),
      ...(argumentSpec.ok ? [] : argumentSpec.errors),
    ]);
  }

  // 2. Schema the rendered policies must validate against.
  let schema: string;
  try {
    schema = buildAuthzSchemaV1(argumentSpec.value);
  } catch (error: unknown) {
    if (error instanceof SchemaSpecError) {
      return rejected([diagnostic("invalid_input", MESSAGES.schemaSpec, "context.tools")]);
    }
    throw error;
  }
  const engine = await getEngine();

  // 3. Untrusted proposal.
  const frozenContext: CompilerContext = context.value;
  deepFreeze(frozenContext);
  let rawProposal: unknown;
  try {
    rawProposal = await model.propose({ requirement: requirement.value, context: frozenContext });
  } catch {
    return rejected([diagnostic("model_failure", MESSAGES.modelFailure)]);
  }

  // 4. Proposal boundary: snapshot + zod.
  const proposal = parseUntrusted(proposalSchema, rawProposal, "proposal", "invalid_proposal");
  if (!proposal.ok) {
    return rejected(proposal.errors);
  }
  if (proposal.value.kind === "clarification") {
    return { status: "needs_clarification", questions: proposal.value.questions };
  }

  // 5. Vocabulary and model consistency.
  const intentErrors = checkIntents(proposal.value.rules, vocabulary.value);
  if (intentErrors.length > 0) {
    return rejected(intentErrors);
  }

  // 6-7. Deterministic rendering, then one formal validation pass. Nothing unvalidated leaves.
  const policies = renderPolicySet(
    proposal.value.rules,
    argumentSpec.value,
    vocabulary.value.tools,
  );
  const validation = engine.validate({ policies, schema });
  if (!validation.valid) {
    return rejected(validation.errors.map(redactEngineDiagnostic));
  }
  // A forbid the engine flags (impossible policy, mixed scripts, ...) may never fire as intended.
  const forbidWarnings = validation.warnings.filter(
    (warning) => warning.policyId?.startsWith("forbid-") === true,
  );
  if (forbidWarnings.length > 0) {
    return rejected(forbidWarnings.map(redactEngineDiagnostic));
  }
  return { status: "compiled", policies, schema, warnings: validation.warnings };
}

/**
 * Engine messages quote the rendered policy text, which holds model-supplied literals. A
 * rejected result ships no policy, so it must not carry those literals either.
 */
function redactEngineDiagnostic(engineDiagnostic: Diagnostic): CompileDiagnostic {
  const { code, severity, policyId, path } = engineDiagnostic;
  return {
    code,
    severity,
    message: `rendered policy rejected by the policy engine (${code})`,
    ...(policyId === undefined ? {} : { policyId }),
    ...(path === undefined ? {} : { path }),
  };
}

/** Internal: lets tests inject an engine provider. */
export function createCompiler(
  model: LanguageModel,
  getEngine: () => Promise<PolicyEngine>,
): PolicyCompiler {
  return Object.freeze({
    compile: async (requirement: string, context: CompilerContext): Promise<CompileResult> => {
      try {
        return await compile(model, getEngine, requirement, context);
      } catch {
        return rejected([diagnostic("compiler_error", MESSAGES.compilerError)]);
      }
    },
  });
}

/**
 * Creates the compiler over an untrusted model port. The policy engine is created lazily once;
 * a failed creation is not cached, and while it fails every compile is rejected.
 */
export function createPolicyCompiler(model: LanguageModel): PolicyCompiler {
  let engine: Promise<PolicyEngine> | undefined;
  const getEngine = (): Promise<PolicyEngine> => {
    engine ??= createPolicyEngine().catch((error: unknown) => {
      engine = undefined;
      throw error;
    });
    return engine;
  };
  return createCompiler(model, getEngine);
}
