import { generateKeyPairSync } from "node:crypto";

import {
  createEd25519SignerFromKeys,
  createEd25519VerifierFromKeys,
  exportPassport,
  projectAttacks,
  sealPassportV2,
  verifyPassport,
  type Signer,
  type Verifier,
} from "@mcpshield/evidence";
import {
  createOpenAiCompatibleModel,
  type LanguageModel,
  type OpenAiCompatibleModelEnv,
} from "@mcpshield/policy-compiler";
import type { ValidationBundle } from "@mcpshield/policy-engine";
import type { SecurityGate, SecurityReport } from "@mcpshield/security-gate";
import {
  canonicalJson,
  cedarLowering,
  contentId,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  domainById,
  domainCoverage,
  liftToIR,
  networkLowering,
  proveProperties,
  type CoverageReport,
  type DomainStatus,
  type ProofProperty,
  type ProofReport,
  type ProofStatus,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import type { DomainTone } from "@mcpshield/ui/components/domain-tile";

import type { OptionalConfig } from "@/env";

import type { FromFixture, Sourced, Unavailable } from "./backend";
import { compileWithProposal, compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { explainProposal, type PlainRule } from "./explain";
import { SAMPLE_REQUIREMENT, VOCABULARY, type Vocabulary } from "./fixtures";
import { attackCorpus, type AttackRunRecord } from "./live-attacks";
import { workspaceState } from "./workspace-context";

/**
 * The whole pipeline over one policy, for a screen that records nothing.
 *
 * Every stage here already exists and is already used: the compiler the register's composer calls,
 * the lift and the four lowerings the hub's layers tab shows, the corpus the attacks tab runs, the
 * prover, the coverage map and the passport the regulator's document is made of. What this module
 * adds is a *source*: each of them is fed a plain `{requirement, ir, bundle, vocabulary}` instead of
 * the live composition, so the same code answers for the built-in example and for a rule a tester
 * just wrote.
 *
 * Three properties hold by construction, and the sandbox is only honest while they do:
 *
 *   - **nothing is written.** No database, no register, no deployment. This module imports none of
 *     them, and a test reads its source to keep it that way;
 *   - **nothing is composed.** No MCP server, no worker thread, no Postgres: the gate builds its
 *     own in-process Cedar engine, and everything else is a pure function;
 *   - **nothing is attested.** The passport is signed with a key this process generated for itself
 *     and carries no attestation, because nothing here is deployed and a signature of the
 *     deployment over an arbitrary policy would be exactly the claim a sandbox must not make.
 */

// --- The policy a screen is looking at --------------------------------------------------------

/** A compiled policy, with everything the pipeline needs to judge it and nothing else. */
export type AuthoredPolicy = {
  /** The rule in the words it was written in. */
  readonly requirement: string;
  readonly ir: SecurityPolicyIR;
  /** `ir-<32 hex>` — `contentId("ir", ir)`, carried so no consumer recomputes it. */
  readonly irId: string;
  readonly bundle: ValidationBundle;
  /** The tools, labels, roles and branches the rule was written against. */
  readonly vocabulary: Vocabulary;
  /**
   * The intent the compiler accepted, when this process has it. It is what the plain-English
   * reading is derived from, and the lift already checked it against the vocabulary. Absent for a
   * policy taken from the live composition, which keeps its IR and not the proposal behind it.
   */
  readonly proposal?: unknown;
};

/**
 * The compiler answered, and the answer is not a policy.
 *
 * Separate from `unavailable`, which says the deployment cannot compile at all: a rule the compiler
 * declined is the tester's rule, and saying so is the point of the screen. Codes only, never the
 * compiler's messages — a message quotes the rule and the vocabulary back.
 */
export type AnalysisDecline = {
  readonly source: "declined";
  readonly code: "needs_clarification" | "rejected" | "model_failure";
  readonly questions?: readonly string[];
  readonly codes?: readonly string[];
};

export type AnalysisResult = Sourced<AuthoredPolicy> | AnalysisDecline;

export type AnalyzeDeps = {
  readonly modelConfig: OptionalConfig<OpenAiCompatibleModelEnv>;
  readonly createModel?: (env: OpenAiCompatibleModelEnv) => LanguageModel;
  readonly vocabulary?: Vocabulary;
};

const NO_MODEL: Unavailable = Object.freeze({
  source: "unavailable",
  reason: "model_not_configured",
});

const BAD_MODEL: Unavailable = Object.freeze({
  source: "unavailable",
  reason: "model_misconfigured",
});

/**
 * Compiles a rule into a policy to look at. Never rejects.
 *
 * The demo model is deliberately **not** a fallback. It knows one rule by heart, so offering it
 * here would answer a tester's own rule with a question about the sample and look like a compiler
 * that understood nothing. "No model is connected" is the honest state, and the built-in example is
 * on the screen either way.
 */
export async function analyzeRequirement(
  requirement: string,
  deps: AnalyzeDeps,
): Promise<AnalysisResult> {
  if (deps.modelConfig.kind === "absent") {
    return NO_MODEL;
  }
  if (deps.modelConfig.kind === "invalid") {
    return BAD_MODEL;
  }
  let model: LanguageModel;
  try {
    model = (deps.createModel ?? createOpenAiCompatibleModel)(deps.modelConfig.value);
  } catch {
    return BAD_MODEL;
  }
  const vocabulary = deps.vocabulary ?? VOCABULARY;
  const compiled = await compileWithProposal(model, requirement, compilerContext(vocabulary));
  switch (compiled.status) {
    case "needs_clarification":
      return { source: "declined", code: "needs_clarification", questions: compiled.questions };
    case "rejected":
      return compiled.codes.includes("model_failure")
        ? { source: "declined", code: "model_failure" }
        : { source: "declined", code: "rejected", codes: compiled.codes };
    case "compiled":
      break;
  }
  const policy = policyFrom(requirement, compiled.proposal, vocabulary);
  // The same guard the register's composer applies: an IR address and a bundle that describe two
  // different compilations would make every stage below answer about a policy nobody compiled.
  if (policy === undefined || canonicalJson(policy.bundle) !== canonicalJson(compiled.bundle)) {
    return { source: "declined", code: "rejected", codes: [MISMATCH_CODE] };
  }
  return { source: "live", data: policy };
}

/** Not a compiler diagnostic: the lift of an accepted proposal disagreed with its own bundle. */
export const MISMATCH_CODE = "lowering_mismatch";

function policyFrom(
  requirement: string,
  proposal: unknown,
  vocabulary: Vocabulary,
): AuthoredPolicy | undefined {
  const lifted = liftToIR(proposal, compilerContext(vocabulary));
  if (!lifted.ok) {
    return undefined;
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    return undefined;
  }
  return Object.freeze({
    requirement,
    ir: lifted.ir,
    irId: contentId("ir", lifted.ir),
    bundle: lowered.output,
    vocabulary,
    proposal,
  });
}

/** The policy the live composition is enforcing, in the shape every stage here takes. */
export function authoredPolicyOf(live: {
  readonly evidence: {
    readonly requirement: string;
    readonly ir: SecurityPolicyIR;
    readonly bundle: ValidationBundle;
  };
  readonly irId: string;
}): AuthoredPolicy {
  return Object.freeze({
    requirement: live.evidence.requirement,
    ir: live.evidence.ir,
    irId: live.irId,
    bundle: live.evidence.bundle,
    vocabulary: VOCABULARY,
  });
}

// --- What this process remembers ---------------------------------------------------------------

/** How many analysed policies a process keeps besides the built-in example. */
export const MAX_REMEMBERED = 8;

type StoredPolicy = {
  readonly policy: AuthoredPolicy;
  /** The plain-English reading of the proposal, when the templates cover it. */
  readonly rules: readonly PlainRule[] | undefined;
  readonly analysedAt: number;
};

type StageResults = {
  attacks?: { readonly record: AttackRunRecord; readonly report: SecurityReport };
  proof?: ProofView;
  coverage?: CoverageView;
  passport?: PassportView;
  /** The exported document, for the download route. Never rendered into a page. */
  passportBody?: string | undefined;
};

type SandboxStore = {
  sample: FromFixture<AuthoredPolicy> | undefined;
  policies: Map<string, StoredPolicy>;
  stages: Map<string, StageResults>;
  running: StageName | undefined;
  analysing: boolean;
  keys: SandboxKeys | undefined;
};

/**
 * Process-wide, not module-wide: the action that analyses a rule and the page that shows the result
 * are compiled into different webpack layers, each with its own copy of this module (see
 * `process-state.ts`). A `let` here would be two variables and the page would never see the run.
 */
function sandboxStore(): SandboxStore {
  return workspaceState<SandboxStore>("policy-sandbox", () => ({
    sample: undefined,
    policies: new Map(),
    stages: new Map(),
    running: undefined,
    analysing: false,
    keys: undefined,
  }));
}

/**
 * The built-in example: the very proposal the live composition enforces, compiled here with no
 * model, no database and no server.
 *
 * Throws if it does not compile. That is not a runtime condition to handle but a defect in this
 * build — the same constants make the live endpoint — and a screen that quietly showed nothing
 * would hide it.
 */
export function samplePolicy(): FromFixture<AuthoredPolicy> {
  const store = sandboxStore();
  if (store.sample === undefined) {
    const policy = policyFrom(SAMPLE_REQUIREMENT, SAMPLE_PROPOSAL, VOCABULARY);
    if (policy === undefined) {
      throw new Error("sandbox_sample_does_not_compile");
    }
    store.sample = Object.freeze({ source: "fixture", data: policy });
    remember(store, policy);
  }
  return store.sample;
}

/** Keeps an analysed policy so the page can show it after the redirect. */
export function rememberPolicy(policy: AuthoredPolicy): void {
  const store = sandboxStore();
  // The example is always present and is never the one evicted.
  samplePolicy();
  remember(store, policy);
}

function remember(store: SandboxStore, policy: AuthoredPolicy): void {
  store.policies.set(policy.irId, {
    policy,
    rules: explainProposal(policy.proposal, policy.vocabulary),
    analysedAt: Date.now(),
  });
  const sampleId = store.sample?.data.irId;
  while (store.policies.size > MAX_REMEMBERED + 1) {
    const oldest = [...store.policies.entries()]
      .filter(([irId]) => irId !== sampleId && irId !== policy.irId)
      .sort((left, right) => left[1].analysedAt - right[1].analysedAt)[0];
    if (oldest === undefined) {
      return;
    }
    store.policies.delete(oldest[0]);
    store.stages.delete(oldest[0]);
  }
}

export type SandboxShown = {
  /** `fixture` is the built-in example; `live` is a policy compiled in this process. */
  readonly source: "fixture" | "live";
  readonly policy: AuthoredPolicy;
  readonly rules: readonly PlainRule[] | undefined;
  /** The caller named a policy this process no longer holds; the example is shown instead. */
  readonly expired: boolean;
};

/** What to show for a `?policy=` value: the policy itself, or the example and why. */
export function readPolicy(irId: string | undefined): SandboxShown {
  const sample = samplePolicy();
  const store = sandboxStore();
  const shownSample = (expired: boolean): SandboxShown => ({
    source: "fixture",
    policy: sample.data,
    rules: store.policies.get(sample.data.irId)?.rules,
    expired,
  });
  if (irId === undefined || irId === sample.data.irId) {
    return shownSample(false);
  }
  const stored = store.policies.get(irId);
  return stored === undefined
    ? shownSample(true)
    : { source: "live", policy: stored.policy, rules: stored.rules, expired: false };
}

/** True while an analysis is in flight in this process. */
export function sandboxBusy(): boolean {
  const store = sandboxStore();
  return store.analysing || store.running !== undefined;
}

/** Runs one analysis at a time: a second caller is told so rather than queued behind it. */
export async function analyzeOnce(
  requirement: string,
  deps: AnalyzeDeps,
): Promise<AnalysisResult | { readonly source: "busy" }> {
  const store = sandboxStore();
  if (store.analysing) {
    return { source: "busy" };
  }
  store.analysing = true;
  try {
    const result = await analyzeRequirement(requirement, deps);
    if (result.source === "live") {
      rememberPolicy(result.data);
    }
    return result;
  } finally {
    store.analysing = false;
  }
}

/** Forgets everything this process analysed. Only a test needs it. */
export function resetSandbox(): void {
  const store = sandboxStore();
  store.sample = undefined;
  store.policies.clear();
  store.stages.clear();
  store.running = undefined;
  store.analysing = false;
}

// --- The stages that cost real work ------------------------------------------------------------

export type StageName = "attacks" | "proof" | "coverage" | "passport";

export type StageFailure = "score_failed" | "proof_failed" | "coverage_failed" | "passport_failed";

export type StageOutcome =
  | { readonly kind: "done" }
  /** Another stage is running in this process. */
  | { readonly kind: "busy" }
  /** The policy is no longer in this process: analyse it again. */
  | { readonly kind: "expired" }
  | { readonly kind: "failed"; readonly code: StageFailure };

export type StageDeps = {
  readonly gate?: SecurityGate;
  readonly clock?: () => Date;
};

export type StageSnapshot = {
  readonly attacks: AttackRunRecord | undefined;
  readonly proof: ProofView | undefined;
  readonly coverage: CoverageView | undefined;
  readonly passport: PassportView | undefined;
  readonly running: StageName | undefined;
};

const DONE: StageOutcome = Object.freeze({ kind: "done" });
const BUSY: StageOutcome = Object.freeze({ kind: "busy" });
const EXPIRED: StageOutcome = Object.freeze({ kind: "expired" });

const STAGE_FAILURE: Readonly<Record<StageName, StageFailure>> = {
  attacks: "score_failed",
  proof: "proof_failed",
  coverage: "coverage_failed",
  passport: "passport_failed",
};

export function stageSnapshot(irId: string): StageSnapshot {
  const store = sandboxStore();
  const results = store.stages.get(irId);
  return {
    attacks: results?.attacks?.record,
    proof: results?.proof,
    coverage: results?.coverage,
    passport: results?.passport,
    running: store.running,
  };
}

/** The exported passport of a policy, for the download route. */
export function passportBody(irId: string): string | undefined {
  return sandboxStore().stages.get(irId)?.passportBody;
}

/**
 * Runs one stage and keeps the result. Never rejects.
 *
 * One at a time for the whole process: the corpus and the prover are seconds of CPU each, and a
 * screen that let every viewer start one would be a way to spend a deployment's CPU from a browser.
 */
export async function runStage(
  irId: string,
  stage: StageName,
  deps: StageDeps = {},
): Promise<StageOutcome> {
  const store = sandboxStore();
  const stored = store.policies.get(irId);
  if (stored === undefined) {
    return EXPIRED;
  }
  if (store.running !== undefined || store.analysing) {
    return BUSY;
  }
  store.running = stage;
  try {
    return await compute(store, stored.policy, stage, deps);
  } catch {
    return { kind: "failed", code: STAGE_FAILURE[stage] };
  } finally {
    store.running = undefined;
  }
}

function bucket(store: SandboxStore, irId: string): StageResults {
  const existing = store.stages.get(irId);
  if (existing !== undefined) {
    return existing;
  }
  const created: StageResults = {};
  store.stages.set(irId, created);
  return created;
}

async function compute(
  store: SandboxStore,
  policy: AuthoredPolicy,
  stage: StageName,
  deps: StageDeps,
): Promise<StageOutcome> {
  const results = bucket(store, policy.irId);
  switch (stage) {
    case "proof": {
      const proof = proveProperties(policy.ir, proofPropertiesFor(policy.ir));
      if (!proof.ok) {
        return { kind: "failed", code: "proof_failed" };
      }
      results.proof = proofView(proof.report);
      return DONE;
    }
    case "coverage": {
      const coverage = domainCoverage(policy.ir, undefined, { attestations: {} });
      if (!coverage.ok) {
        return { kind: "failed", code: "coverage_failed" };
      }
      results.coverage = coverageView(coverage.report);
      return DONE;
    }
    case "attacks": {
      const run = await corpus(policy, results, deps);
      return run === undefined ? { kind: "failed", code: "score_failed" } : DONE;
    }
    case "passport":
      return await seal(policy, results, deps);
  }
}

/** The corpus against this policy, reusing the run this process already has. */
async function corpus(
  policy: AuthoredPolicy,
  results: StageResults,
  deps: StageDeps,
): Promise<SecurityReport | undefined> {
  const kept = results.attacks;
  if (kept !== undefined) {
    return kept.report;
  }
  const run = await attackCorpus(
    { bundle: policy.bundle, vocabulary: policy.vocabulary, irId: policy.irId },
    deps.gate,
  );
  if (!run.ok) {
    return undefined;
  }
  results.attacks = { record: run.record, report: run.report };
  return run.report;
}

async function seal(
  policy: AuthoredPolicy,
  results: StageResults,
  deps: StageDeps,
): Promise<StageOutcome> {
  const layers = layersOf(policy.ir);
  if (layers === undefined) {
    return { kind: "failed", code: "passport_failed" };
  }
  const report = await corpus(policy, results, deps);
  if (report === undefined) {
    return { kind: "failed", code: "score_failed" };
  }
  const attacks = projectAttacks(report, { irId: policy.irId, cedar: policy.bundle });
  if (!attacks.ok) {
    return { kind: "failed", code: "passport_failed" };
  }
  const coverage = domainCoverage(policy.ir, undefined, { attestations: {} });
  if (!coverage.ok) {
    return { kind: "failed", code: "coverage_failed" };
  }
  const keys = sandboxKeys();
  const sealed = sealPassportV2(
    {
      version: "passport-v2",
      requirement: policy.requirement,
      ir: policy.ir,
      layers,
      consistency: crossLayerCheck(policy.ir, layers),
      attacks: attacks.attacks,
      coverage: coverage.report,
      // Nothing is deployed from here, so no mechanism may be claimed. The seal refuses an
      // attestation it has no signed document for, and this is the honest empty set.
      attestations: {},
    },
    {
      signer: keys.signer,
      verifier: keys.verifier,
      clock: { now: deps.clock ?? (() => new Date()) },
    },
  );
  if (!sealed.ok) {
    // A refusal is a result, not a failure: why a policy cannot carry a passport is the one thing
    // this panel exists to show.
    results.passport = Object.freeze({ sealed: false, code: sealed.code });
    results.passportBody = undefined;
    return DONE;
  }
  const verified = verifyPassport(sealed.passport, { verifier: keys.verifier });
  results.passport = Object.freeze({
    sealed: true,
    irId: sealed.passport.irId,
    keyId: keys.signer.keyId,
    producedAt: sealed.passport.producedAt,
    valid: verified.valid,
    failures: Object.freeze(verified.failures.map((failure) => failure.code)),
    digests: Object.freeze(
      Object.entries(sealed.passport.digests)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([section, digest]) => Object.freeze({ section, digest })),
    ),
  });
  results.passportBody = exportPassport(sealed.passport);
  return DONE;
}

function layersOf(ir: SecurityPolicyIR):
  | {
      readonly cedar: ValidationBundle;
      readonly database: unknown;
      readonly network: unknown;
      readonly dataFlow: unknown;
    }
  | undefined {
  const cedar = cedarLowering.lower(ir);
  const database = databaseLowering.lower(ir);
  const network = networkLowering.lower(ir);
  const dataFlow = dataFlowLowering.lower(ir);
  return cedar.ok && database.ok && network.ok && dataFlow.ok
    ? {
        cedar: cedar.output,
        database: database.output,
        network: network.output,
        dataFlow: dataFlow.output,
      }
    : undefined;
}

// --- Keys: this process signs for itself -------------------------------------------------------

export type SandboxKeys = { readonly signer: Signer; readonly verifier: Verifier };

/**
 * An Ed25519 pair this process made for itself, and the only key a sandbox passport is signed with.
 *
 * Never the deployment's evidence key. A reviewer who could have that key sign a passport over any
 * policy they typed would walk away with a document the regulator cannot tell from the bank's own.
 * A key that exists for one process says exactly what it is worth.
 */
export function sandboxKeys(): SandboxKeys {
  const store = sandboxStore();
  store.keys ??= freshKeys();
  return store.keys;
}

function freshKeys(): SandboxKeys {
  const pair = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const signer = createEd25519SignerFromKeys({ privateKey: pair.privateKey });
  const verifier = createEd25519VerifierFromKeys({ publicKey: pair.publicKey });
  if (!signer.ok || !verifier.ok) {
    throw new Error("sandbox_keys_unavailable");
  }
  return Object.freeze({ signer: signer.signer, verifier: verifier.verifier });
}

// --- Proof ------------------------------------------------------------------------------------

/** The sinks a reviewer cares about: the agent itself, and the world outside the perimeter. */
const EGRESS_SINKS = ["agent_response", "external_network"] as const;

/**
 * What to ask the prover about this policy: one statement per tool and per data class, in a fixed
 * order, derived from the IR and never from a screen.
 *
 * A refuted statement is information, not a defect — "this tool is reachable" is what a permit is
 * for. The list is bounded by the vocabulary (the example gives 24 of the prover's 256).
 */
export function proofPropertiesFor(ir: SecurityPolicyIR): readonly ProofProperty[] {
  const tools = ir.resources
    .filter((resource) => resource.kind === "tool")
    .map((resource) => resource.id)
    .sort(byCodeUnits);
  return Object.freeze<readonly ProofProperty[]>([
    { kind: "no_privilege_escalation" },
    ...tools.flatMap((tool): readonly ProofProperty[] => [
      { kind: "forbidden_tool_unreachable", tool },
      { kind: "requires_acting_for_user", tool },
      { kind: "restricted_to_own_branch", tool },
    ]),
    ...ir.dataClasses.flatMap((dataClass): readonly ProofProperty[] =>
      EGRESS_SINKS.map((sink) => ({
        kind: "data_class_cannot_egress",
        dataClass: dataClass.id,
        sink,
      })),
    ),
  ]);
}

function byCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export type ProofRow = {
  readonly kind: ProofProperty["kind"];
  /** What was asked, in words. */
  readonly statement: string;
  /** The tool or the class and sink the statement is about; absent for a global statement. */
  readonly subject: string | undefined;
  readonly status: ProofStatus;
  readonly checked: number;
  readonly reason: string | undefined;
  readonly counterexample:
    { readonly kind: "request" | "pair" | "flow"; readonly rules: readonly string[] } | undefined;
};

export type ProofView = {
  readonly irId: string;
  readonly budget: number;
  readonly summary: ProofReport["summary"];
  readonly assumptions: readonly string[];
  readonly rows: readonly ProofRow[];
};

const STATEMENT: Readonly<Record<ProofProperty["kind"], string>> = {
  forbidden_tool_unreachable: "No caller can invoke this tool at all",
  requires_acting_for_user: "Every call this tool allows is made on behalf of a user",
  restricted_to_own_branch: "Every call this tool allows stays in the caller's own branch",
  no_privilege_escalation: "Dropping a label, a role or a user never widens what is allowed",
  data_class_cannot_egress: "This class of data cannot reach this destination",
};

function subjectOf(property: ProofProperty): string | undefined {
  switch (property.kind) {
    case "no_privilege_escalation":
      return undefined;
    case "data_class_cannot_egress":
      return `${property.dataClass} → ${property.sink}`;
    default:
      return property.tool;
  }
}

export function proofView(report: ProofReport): ProofView {
  return Object.freeze({
    irId: report.irId,
    budget: report.budget,
    summary: report.summary,
    assumptions: Object.freeze([...report.assumptions]),
    rows: Object.freeze(
      report.properties.map((entry) =>
        Object.freeze({
          kind: entry.property.kind,
          statement: STATEMENT[entry.property.kind],
          subject: subjectOf(entry.property),
          status: entry.status,
          checked: entry.checked,
          reason: entry.reason,
          counterexample:
            entry.counterexample === undefined
              ? undefined
              : Object.freeze({
                  kind: entry.counterexample.kind,
                  rules: Object.freeze(
                    entry.counterexample.kind === "pair"
                      ? [
                          ...new Set([
                            ...entry.counterexample.weaker.rules,
                            ...entry.counterexample.stronger.rules,
                          ]),
                        ].sort(byCodeUnits)
                      : [...entry.counterexample.point.rules],
                  ),
                }),
        }),
      ),
    ),
  });
}

// --- Coverage ---------------------------------------------------------------------------------

const DOMAIN_TONE: Readonly<Record<DomainStatus, DomainTone>> = {
  proven: "proven",
  enforced: "enforced",
  specified: "open",
  not_enforced: "open",
};

export type CoverageRow = {
  readonly id: string;
  readonly title: string;
  readonly status: DomainStatus;
  readonly tone: DomainTone;
  readonly backedBy: readonly string[];
};

export type CoverageView = {
  readonly registryId: string;
  readonly irId: string;
  readonly deployGate: "clear" | "blocked";
  readonly blockers: readonly { readonly reason: string; readonly detail: string }[];
  readonly counts: readonly { readonly status: DomainStatus; readonly count: number }[];
  readonly domains: readonly CoverageRow[];
  readonly invariants: readonly {
    readonly id: string;
    readonly status: string;
    readonly reason: string | undefined;
    readonly domainIds: readonly string[];
  }[];
};

export function coverageView(report: CoverageReport): CoverageView {
  return Object.freeze({
    registryId: report.registryId,
    irId: report.irId,
    deployGate: report.deployGate,
    blockers: Object.freeze(
      report.blockers.map((blocker) =>
        Object.freeze({
          reason: blocker.reason,
          detail:
            "domainId" in blocker
              ? blocker.domainId
              : `${blocker.invariant} · ${blocker.domainIds.join(", ")}`,
        }),
      ),
    ),
    counts: Object.freeze(
      Object.entries(report.byStatus).map(([status, count]) =>
        Object.freeze({ status: status as DomainStatus, count }),
      ),
    ),
    domains: Object.freeze(
      report.domains.map((domain) =>
        Object.freeze({
          id: domain.domainId,
          title: domainById(domain.domainId)?.title ?? domain.slug,
          status: domain.status,
          tone: DOMAIN_TONE[domain.status],
          backedBy: Object.freeze([...domain.backedBy]),
        }),
      ),
    ),
    invariants: Object.freeze(
      report.invariants.invariants.map((invariant) =>
        Object.freeze({
          id: invariant.id,
          status: invariant.status,
          reason: invariant.reason,
          domainIds: Object.freeze([...invariant.domainIds]),
        }),
      ),
    ),
  });
}

// --- Passport ---------------------------------------------------------------------------------

export type PassportView =
  | {
      readonly sealed: true;
      readonly irId: string;
      /** The first 32 hex digits of SHA-256 over this process's own public key. */
      readonly keyId: string;
      readonly producedAt: string;
      /** `verifyPassport` under the same key, re-run on the document just made. */
      readonly valid: boolean;
      readonly failures: readonly string[];
      readonly digests: readonly { readonly section: string; readonly digest: string }[];
    }
  | { readonly sealed: false; readonly code: string };
