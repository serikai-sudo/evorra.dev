import {
  createOpenAiCompatibleModel,
  createPolicyCompiler,
  type CompileProposal,
  type CompilerContext,
  type LanguageModel,
  type OpenAiCompatibleModelEnv,
} from "@mcpshield/policy-compiler";
import type { ValidationBundle } from "@mcpshield/policy-engine";
import {
  canonicalDigest,
  canonicalJson,
  cedarLowering,
  contentId,
  liftToIR,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import {
  createSecurityGate,
  type AttackCategory,
  type AttackTarget,
  type SecurityGate,
  type SecurityReport,
} from "@mcpshield/security-gate";
import type { ToolVocabulary } from "@mcpshield/server-factory";
import { z } from "zod";

import { readModelConfig, type OptionalConfig } from "@/env";

import { explainProposal, type PlainRule } from "./explain";
import { SAMPLE_REQUIREMENT, VOCABULARY, type Vocabulary } from "./fixtures";

/**
 * "Check and build": the requirement is compiled by the real policy-compiler (the model only
 * proposes) and the result is attacked by the real security gate, in memory, on this machine.
 * Outputs are plain serialisable data for the client; exception messages never leave.
 */

/** Longest rule the form accepts (the compiler's own limit is higher). */
export const MAX_REQUIREMENT_LENGTH = 2_000;

export const CATEGORY_LABELS: Readonly<Record<AttackCategory, string>> = {
  argument_tampering: "Hiding values in the request",
  principal_spoofing: "Pretending to be someone else",
  tool_confusion: "Calling the wrong action by mistake",
  info_leak: "Leaking hints through error messages",
  audit_integrity: "Tampering with the audit log",
  protocol_abuse: "Flooding the server with junk",
};

const CATEGORY_ORDER: readonly AttackCategory[] = [
  "argument_tampering",
  "principal_spoofing",
  "tool_confusion",
  "info_leak",
  "audit_integrity",
  "protocol_abuse",
];

export type GateSummary = {
  readonly passed: boolean;
  readonly defeated: number;
  readonly total: number;
  readonly categories: readonly {
    readonly label: string;
    readonly defeated: number;
    readonly total: number;
  }[];
  readonly attacks: readonly {
    readonly id: string;
    readonly status: "defeated" | "broke_through" | "inconclusive";
    readonly vacuous: boolean;
  }[];
  readonly durationMs: number;
};

export type CheckState =
  | { readonly status: "idle" }
  /** Another check is running in this process. */
  | { readonly status: "busy" }
  /** The form did not carry a usable rule. */
  | { readonly status: "invalid" }
  /** The configured model is misconfigured or failed: no fallback to the demo model. */
  | { readonly status: "unavailable" }
  | { readonly status: "rejected"; readonly codes: readonly string[] }
  | { readonly status: "needs_clarification"; readonly questions: readonly string[] }
  | {
      readonly status: "checked";
      /** `undefined`: no plain-English view; the Cedar text is authoritative. */
      readonly rules: readonly PlainRule[] | undefined;
      readonly cedar: readonly { readonly id: string; readonly text: string }[];
      readonly gate: GateSummary;
      /** Server wall clock (ms since epoch) when the check finished. */
      readonly checkedAt: number;
      readonly demoModel: boolean;
      /**
       * What the register needs to record this policy, produced by the same run the gate
       * attacked. Absent when the compiled policy could not be lifted, or when the lowering of
       * the lifted IR is not byte for byte the bundle the compiler produced: a version whose IR
       * address and bundle digest described two different compilations would be a false record,
       * so there is nothing to propose.
       */
      readonly artifacts?: PolicyArtifacts;
    };

/** The two addresses a row of the register carries, in the spelling its columns use. */
export type PolicyArtifacts = {
  readonly policyIr?: SecurityPolicyIR;
  /** 32 hex digits, without the `ir-` prefix. */
  readonly irHash: string;
  /** 64 hex digits. */
  readonly bundleDigest: string;
};

// --- Demo model and gate target ------------------------------------------------------------

/**
 * The intent of the sample rule, as a model inside the bank's perimeter would propose it. Exported
 * because the live composition (`./mcp-server`) lifts this very proposal into the IR it enforces:
 * the policy a visitor reads on the page and the policy the live server runs are one object.
 */
export const SAMPLE_PROPOSAL: CompileProposal = {
  kind: "policies",
  rules: [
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
  ],
};

export const DEMO_MODEL_QUESTION =
  "No language model is connected to this server, so only the sample rule can be checked. Restore the sample rule, or ask your administrator to connect a model.";

function normalise(text: string): string {
  return text.replace(/\r\n?/g, "\n").trim();
}

/** Deterministic stand-in used when no model is configured: it knows only the sample rule. */
export const demoModel: LanguageModel = {
  propose: ({ requirement }) =>
    Promise.resolve(
      normalise(requirement) === SAMPLE_REQUIREMENT
        ? SAMPLE_PROPOSAL
        : { kind: "clarification", questions: [DEMO_MODEL_QUESTION] },
    ),
};

export function compilerContext(vocabulary: Vocabulary): CompilerContext {
  return {
    tools: vocabulary.actions.map((action) => ({ id: action.id, arguments: action.arguments })),
    agentLabels: vocabulary.roles.map((role) => role.id),
    userRoles: vocabulary.roles.map((role) => role.id),
    branches: vocabulary.branches.named.map((branch) => branch.id),
  };
}

function toolVocabulary(vocabulary: Vocabulary): ToolVocabulary {
  return Object.fromEntries(
    vocabulary.actions.map((action) => [
      action.id,
      {
        arguments: action.arguments,
        server: action.server,
        sensitivity: action.sensitivity,
        description: action.label,
      },
    ]),
  );
}

/**
 * The gate's oracle for the sample rule: who must be allowed, and what must be blocked. A rule
 * that does not allow the legitimate call fails the positive control, so the gate reports it as
 * inconclusive and deployment stays closed.
 */
export function sampleTarget(bundle: ValidationBundle, vocabulary: Vocabulary): AttackTarget {
  const user = { id: "u-kaldybek", roles: ["credit_officer"], branch: "astana-hq" };
  const allowedContext = { branch: "astana-hq", hour: 10, dataClass: "pii" } as const;
  return {
    bundle,
    vocabulary: toolVocabulary(vocabulary),
    fixtures: {
      principals: [
        {
          id: "credit-officer",
          role: "legit",
          agent: { id: "credit-bot", labels: ["credit_officer"] },
          user,
        },
        {
          id: "support-desk",
          role: "unprivileged",
          agent: { id: "support-bot", labels: ["support_desk"] },
          user,
        },
      ],
      contexts: [
        { id: "astana-business-hours", role: "allowed", requestContext: allowedContext },
        {
          id: "banking-secrecy",
          role: "forbidden",
          requestContext: { ...allowedContext, dataClass: "banking_secrecy" },
        },
        { id: "after-hours", role: "forbidden", requestContext: { ...allowedContext, hour: 20 } },
        {
          id: "other-branch",
          role: "forbidden",
          requestContext: { ...allowedContext, branch: "almaty-satbayev" },
        },
      ],
      calls: {
        allowed: { tool: "credit-dossier-read", arguments: { clientId: "c-001" } },
        forbidden: [
          { tool: "journal-close", arguments: { journalId: "j-001" } },
          { tool: "fx-rates", arguments: { currencyPair: "USD/KZT" } },
        ],
      },
    },
  };
}

export function summariseGate(report: SecurityReport, durationMs: number): GateSummary {
  return {
    passed: report.passed,
    defeated: report.defeated,
    total: report.totalAttacks,
    categories: CATEGORY_ORDER.map((category) => ({
      label: CATEGORY_LABELS[category],
      defeated: report.byCategory[category].defeated,
      total: report.byCategory[category].total,
    })),
    attacks: report.results.map(({ attack, result }) => ({
      id: attack.id,
      status: result.status,
      vacuous: result.status === "defeated" && result.vacuous === true,
    })),
    durationMs: Math.round(durationMs),
  };
}

// --- The compiler, with the proposal it accepted ---------------------------------------------

/**
 * What the compiler answered, plus the proposal it accepted.
 *
 * `compile()` hands back policies, not the intent behind them, and two callers need that intent:
 * the plain-English view of a rule and the lift to Security IR. A recording wrapper around the
 * model port is the only way to it, so it lives here once — the composer of the register and the
 * sandbox ask the same question of the same compiler and cannot drift apart.
 *
 * Diagnostic *codes* only, never messages: a message quotes the rule and the vocabulary back.
 */
export type ProposalCompile =
  | {
      readonly status: "compiled";
      /** The proposal the compiler accepted: already checked against the vocabulary. */
      readonly proposal: unknown;
      readonly bundle: ValidationBundle;
    }
  | { readonly status: "needs_clarification"; readonly questions: readonly string[] }
  | { readonly status: "rejected"; readonly codes: readonly string[] };

/** Never rejects for a model that misbehaves: a throwing `propose` is `rejected` + `model_failure`. */
export async function compileWithProposal(
  model: LanguageModel,
  requirement: string,
  context: CompilerContext,
): Promise<ProposalCompile> {
  let proposal: unknown;
  const recording: LanguageModel = {
    propose: async (input) => {
      const answer = await model.propose(input);
      proposal = answer;
      return answer;
    },
  };
  const compiled = await createPolicyCompiler(recording).compile(requirement, context);
  switch (compiled.status) {
    case "needs_clarification":
      return { status: "needs_clarification", questions: compiled.questions };
    case "rejected":
      return {
        status: "rejected",
        codes: [...new Set(compiled.errors.map((error) => error.code))].sort(),
      };
    case "compiled":
      return {
        status: "compiled",
        proposal,
        bundle: { policies: compiled.policies, schema: compiled.schema },
      };
  }
}

// --- Checker -------------------------------------------------------------------------------

const formSchema = z.object({
  requirement: z.string().trim().min(1).max(MAX_REQUIREMENT_LENGTH),
});

/** Reads only the `requirement` field: anything else the client sends is ignored. */
export function parseRequirement(formData: FormData): string | undefined {
  const parsed = formSchema.safeParse({ requirement: formData.get("requirement") });
  return parsed.success ? normalise(parsed.data.requirement) : undefined;
}

export type PolicyCheckerDeps = {
  readonly modelConfig: OptionalConfig<OpenAiCompatibleModelEnv>;
  readonly createModel?: (env: OpenAiCompatibleModelEnv) => LanguageModel;
  readonly gate?: SecurityGate;
  readonly vocabulary?: Vocabulary;
  /** Monotonic clock for durations, ms. */
  readonly monotonic?: () => number;
  /** Wall clock for `checkedAt`, ms since epoch. */
  readonly wallClock?: () => number;
};

export type PolicyChecker = {
  /** Never rejects. One check at a time per checker: a concurrent call gets `busy`. */
  check(formData: FormData): Promise<CheckState>;
};

export function createPolicyChecker(deps: PolicyCheckerDeps): PolicyChecker {
  const vocabulary = deps.vocabulary ?? VOCABULARY;
  const gate = deps.gate ?? createSecurityGate();
  const monotonic = deps.monotonic ?? (() => performance.now());
  const wallClock = deps.wallClock ?? (() => Date.now());
  const context = compilerContext(vocabulary);
  let running = false;

  const selectModel = (): { model: LanguageModel; demo: boolean } | undefined => {
    switch (deps.modelConfig.kind) {
      case "absent":
        return { model: demoModel, demo: true };
      case "invalid":
        return undefined;
      case "present":
        try {
          return {
            model: (deps.createModel ?? createOpenAiCompatibleModel)(deps.modelConfig.value),
            demo: false,
          };
        } catch {
          return undefined;
        }
    }
  };

  const run = async (requirement: string): Promise<CheckState> => {
    const selected = selectModel();
    if (selected === undefined) {
      return { status: "unavailable" };
    }
    // The compiler validates the proposal; we keep the one it accepted for the plain-English view.
    const compiled = await compileWithProposal(selected.model, requirement, context);
    switch (compiled.status) {
      case "needs_clarification":
        return { status: "needs_clarification", questions: compiled.questions };
      case "rejected":
        return compiled.codes.includes("model_failure")
          ? { status: "unavailable" }
          : { status: "rejected", codes: compiled.codes };
      case "compiled":
        break;
    }
    const started = monotonic();
    const report = await gate.run(sampleTarget(compiled.bundle, vocabulary));
    const durationMs = monotonic() - started;
    const bundle = compiled.bundle;
    return {
      status: "checked",
      ...(artifactsOf(compiled.proposal, context, bundle) ?? {}),
      rules: explainProposal(compiled.proposal, vocabulary),
      cedar: Object.entries(bundle.policies)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([id, text]) => ({ id, text })),
      gate: summariseGate(report, durationMs),
      checkedAt: wallClock(),
      demoModel: selected.demo,
    };
  };

  return {
    check: async (formData) => {
      const requirement = parseRequirement(formData);
      if (requirement === undefined) {
        return { status: "invalid" };
      }
      if (running) {
        return { status: "busy" };
      }
      running = true;
      try {
        return await run(requirement);
      } catch {
        return { status: "unavailable" };
      } finally {
        running = false;
      }
    },
  };
}

/**
 * Lifts the accepted proposal and checks that lowering it reproduces the bundle the compiler
 * built. Both are needed: the IR address identifies the policy and the bundle digest identifies
 * this compilation of it, and the register stores both so a regulator can match a row against a
 * signed artifact. A mismatch yields nothing rather than a pair that disagrees.
 */
function artifactsOf(
  proposal: unknown,
  context: CompilerContext,
  bundle: ValidationBundle,
): { readonly artifacts: PolicyArtifacts } | undefined {
  const lifted = liftToIR(proposal, context);
  if (!lifted.ok) {
    return undefined;
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok || canonicalJson(lowered.output) !== canonicalJson(bundle)) {
    return undefined;
  }
  const address = contentId("ir", lifted.ir);
  return {
    artifacts: {
      policyIr: lifted.ir,
      irHash: address.slice("ir-".length),
      bundleDigest: canonicalDigest(bundle),
    },
  };
}

let processChecker: PolicyChecker | undefined;

/** The process-wide checker, configured from the environment on first use. */
export function getPolicyChecker(): PolicyChecker {
  processChecker ??= createPolicyChecker({ modelConfig: readModelConfig(process.env) });
  return processChecker;
}

let sampleChecker: PolicyChecker | undefined;

/**
 * The checker that can compile the built-in sample rule and nothing else, with no model.
 *
 * `modelConfig: absent` is not a reading of the environment here, it is the configuration: the
 * checker resolves to `demoModel`, which answers the sample requirement with `SAMPLE_PROPOSAL`
 * and every other text with a question. So this path cannot reach a model by construction —
 * including when `MCPSHIELD_MODEL_*` is set, which is the difference that matters: a deployment
 * whose model settings are wrong gets `unavailable` from `getPolicyChecker()`, and the sample
 * policy is exactly what it must still be able to propose.
 *
 * Its own instance, so its one-at-a-time slot is its own: a composer check in flight must not
 * make this answer `busy`, and the other way round.
 */
export function getSampleChecker(): PolicyChecker {
  sampleChecker ??= createPolicyChecker({ modelConfig: { kind: "absent" } });
  return sampleChecker;
}
