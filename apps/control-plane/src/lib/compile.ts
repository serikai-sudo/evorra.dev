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
    let proposal: unknown;
    const recording: LanguageModel = {
      propose: async (input) => {
        const answer = await selected.model.propose(input);
        proposal = answer;
        return answer;
      },
    };
    const compiled = await createPolicyCompiler(recording).compile(requirement, context);
    switch (compiled.status) {
      case "needs_clarification":
        return { status: "needs_clarification", questions: compiled.questions };
      case "rejected": {
        const codes = [...new Set(compiled.errors.map((error) => error.code))].sort();
        return codes.includes("model_failure")
          ? { status: "unavailable" }
          : { status: "rejected", codes };
      }
      case "compiled":
        break;
    }
    const started = monotonic();
    const report = await gate.run(
      sampleTarget({ policies: compiled.policies, schema: compiled.schema }, vocabulary),
    );
    const durationMs = monotonic() - started;
    return {
      status: "checked",
      rules: explainProposal(proposal, vocabulary),
      cedar: Object.entries(compiled.policies)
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

// --- Deploy --------------------------------------------------------------------------------

export type DeployState =
  | { readonly status: "idle" }
  /** The fresh check did not pass (or needs answers): nothing goes live. */
  | { readonly status: "not_ready" }
  | { readonly status: "busy" }
  | { readonly status: "invalid" }
  | { readonly status: "unavailable" };

/**
 * v1 has no runtime to start servers (step `pep`): a passing deploy opens the demo server.
 * Nothing changes on deploy, so there is nothing to audit yet.
 */
export const DEMO_SERVER_PATH = "/servers/credit-dossier";

/**
 * Deployment requires a fresh, passing check of the text submitted with the deploy request;
 * an earlier result shown in the browser is never trusted.
 */
export function deployDecision(outcome: CheckState): "deploy" | DeployState {
  if (outcome.status === "checked" && outcome.gate.passed) {
    return "deploy";
  }
  switch (outcome.status) {
    case "busy":
    case "invalid":
    case "unavailable":
      return { status: outcome.status };
    case "idle":
    case "rejected":
    case "needs_clarification":
    case "checked":
      return { status: "not_ready" };
  }
}

let processChecker: PolicyChecker | undefined;

/** The process-wide checker, configured from the environment on first use. */
export function getPolicyChecker(): PolicyChecker {
  processChecker ??= createPolicyChecker({ modelConfig: readModelConfig(process.env) });
  return processChecker;
}
