import type {
  AuthzAction,
  DataClass,
  Diagnostic,
  DiagnosticCode,
  PolicySet,
  ToolArgumentsSpec,
} from "@mcpshield/policy-engine";

/**
 * Public contract of the policy compiler. The model is an untrusted proposer: everything it
 * returns is snapshotted, parsed and checked against the context vocabulary before rendering,
 * and every rendered policy set is validated by the policy engine before it leaves.
 */

// --- Vocabulary ---------------------------------------------------------------------------

export type ToolDescriptor = {
  readonly id: string;
  /** Declared tool-call arguments; the only names argument constraints may reference. */
  readonly arguments: ToolArgumentsSpec;
};

/** The vocabulary a model may use. References outside of it are rejected. */
export type CompilerContext = {
  readonly tools: readonly ToolDescriptor[];
  readonly agentLabels: readonly string[];
  readonly userRoles: readonly string[];
  readonly branches?: readonly string[];
};

// --- Model proposal -----------------------------------------------------------------------

export type ArgumentConstraint =
  | { readonly name: string; readonly op: "lte" | "gte"; readonly value: number }
  | { readonly name: string; readonly op: "eq"; readonly value: string | number | boolean }
  | {
      readonly name: string;
      readonly op: "in";
      readonly value: readonly string[] | readonly number[];
    };

export type IntentResource =
  | { readonly tool: string }
  | { readonly anyTool: true }
  | { readonly dataClass: DataClass }
  | { readonly anyData: true };

export type IntentConditions = {
  /**
   * The on-behalf-of user must belong to the request's branch. Only `true` is accepted: a
   * `false` would be ambiguous ("no requirement" vs "branches must differ").
   */
  readonly branchMatchesOnBehalfOf?: true;
  /** The on-behalf-of user must hold ALL of these roles. */
  readonly onBehalfOfRoles?: readonly string[];
  /** The request's branch must be one of these (vocabulary: CompilerContext.branches). */
  readonly branchIn?: readonly string[];
  /** Half-open hour window [from, to) over context.hour; 0 <= from < to <= 24. */
  readonly hourRange?: { readonly from: number; readonly to: number };
  /** Data resources: resource.dataClass; tool calls: context.dataClass. */
  readonly dataClassIn?: readonly DataClass[];
  /** Only with a `{ tool }` resource and only for arguments that tool declares. */
  readonly argumentConstraints?: readonly ArgumentConstraint[];
};

/** One rule as proposed by the model. */
export type PolicyIntent = {
  readonly effect: "permit" | "forbid";
  /** The agent must carry ALL of these labels. */
  readonly principalLabels?: readonly string[];
  readonly actions: readonly AuthzAction[];
  readonly resource: IntentResource;
  readonly conditions?: IntentConditions;
};

export type CompileProposal =
  | { readonly kind: "policies"; readonly rules: readonly PolicyIntent[] }
  | { readonly kind: "clarification"; readonly questions: readonly string[] };

/** Untrusted model port. Step 2.1 uses deterministic fakes only; no network. */
export type LanguageModel = {
  propose(input: {
    readonly requirement: string;
    readonly context: CompilerContext;
  }): Promise<CompileProposal>;
};

// --- Result -------------------------------------------------------------------------------

export type CompileDiagnosticCode =
  | DiagnosticCode
  | "invalid_input"
  | "model_failure"
  | "invalid_proposal"
  | "unknown_reference"
  | "inconsistent_intent"
  | "compiler_error";

/**
 * Superset of the engine's Diagnostic. Messages never contain values from the requirement,
 * the model output or the vocabulary: only paths and fixed texts (engine schema/policy
 * diagnostics may describe the rendered policy text).
 */
export type CompileDiagnostic = Omit<Diagnostic, "code"> & {
  readonly code: CompileDiagnosticCode;
};

export type CompileResult =
  | {
      readonly status: "compiled";
      /** Validated by the policy engine against `schema`. */
      readonly policies: PolicySet;
      readonly schema: string;
      readonly warnings: readonly Diagnostic[];
    }
  | { readonly status: "needs_clarification"; readonly questions: readonly string[] }
  | { readonly status: "rejected"; readonly errors: readonly CompileDiagnostic[] };

export type PolicyCompiler = {
  /** Never rejects. Anything but a verified compilation carries no policies. */
  readonly compile: (requirement: string, context: CompilerContext) => Promise<CompileResult>;
};
