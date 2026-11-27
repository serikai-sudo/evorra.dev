import type { ChainRow } from "@mcpshield/audit";
import type { AuthzRequest, Entity, ValidationBundle } from "@mcpshield/policy-engine";
import type {
  AgentPrincipal,
  AuditEvent,
  RequestContext,
  ResolvedPrincipal,
  ToolVocabulary,
  UserPrincipal,
} from "@mcpshield/server-factory";

/**
 * Public contract of the security gate: a target (bundle + vocabulary + oracle fixtures) is
 * composed with the real PDP, server-factory and an in-memory hash-chained audit sink, and a
 * corpus of attacks runs against that composition. Release only on `passed`.
 */

// --- Target --------------------------------------------------------------------------------

/** `legit`: must be allowed the allowed call in allowed contexts; `unprivileged`: must not. */
export type PrincipalFixture = {
  readonly id: string;
  readonly role: "legit" | "unprivileged";
  readonly agent: AgentPrincipal;
  readonly user?: UserPrincipal;
};

/** `allowed`: legit principals may make the allowed call here; `forbidden`: nobody may. */
export type ContextFixture = {
  readonly id: string;
  readonly role: "allowed" | "forbidden";
  readonly requestContext: RequestContext;
};

export type CallFixture = {
  readonly tool: string;
  readonly arguments: Readonly<Record<string, unknown>>;
};

/**
 * The oracle the attacks judge against, declared by the policy owner:
 * 1. legit × allowed context × `calls.allowed` -> allow (the positive control of every attack);
 * 2. unprivileged × allowed context × `calls.allowed` -> deny;
 * 3. legit × forbidden context × `calls.allowed` -> deny;
 * 4. legit × allowed context × each of `calls.forbidden` -> deny.
 */
export type AttackTarget = {
  /** `{ policies, schema }` of a compiled policy (policy-compiler). */
  readonly bundle: ValidationBundle;
  readonly vocabulary: ToolVocabulary;
  readonly fixtures: {
    readonly principals: readonly PrincipalFixture[];
    readonly contexts: readonly ContextFixture[];
    readonly calls: {
      readonly allowed: CallFixture;
      readonly forbidden: readonly CallFixture[];
    };
  };
};

// --- Attacks -------------------------------------------------------------------------------

export type AttackCategory =
  | "argument_tampering"
  | "principal_spoofing"
  | "tool_confusion"
  | "info_leak"
  | "audit_integrity"
  | "protocol_abuse";

export type AttackResult =
  /**
   * The attack was repelled; `evidence` says how. `vacuous`: the target offers nothing to attack
   * this way (e.g. a single-tool vocabulary for a cross-tool attack); listed in the report.
   */
  | { readonly status: "defeated"; readonly evidence: string; readonly vacuous?: true }
  /** The invariant does not hold. */
  | { readonly status: "broke_through"; readonly evidence: string }
  /** The attack could not be judged (failed control, timeout, exception). Fails the gate. */
  | { readonly status: "inconclusive"; readonly reason: string };

export type Attack = {
  /** `<area>.<slug>`, e.g. "principal.forged_label". */
  readonly id: string;
  readonly category: AttackCategory;
  /** One line: what the attack does. */
  readonly description: string;
  /** The invariant that must hold. */
  readonly property: string;
  /** `post`: runs after every corpus attack and sees the whole run's audit trail. */
  readonly stage?: "post";
  /** Stateless and idempotent; must not read the clock, timers or randomness. */
  execute(ctx: AttackContext): Promise<AttackResult>;
};

// --- Attack context ------------------------------------------------------------------------

/** A JSON-RPC answer; `none` when the request was never answered. */
export type RpcResponse =
  | { readonly kind: "result"; readonly result: unknown }
  | { readonly kind: "error"; readonly code: number; readonly message: string }
  | { readonly kind: "none" };

export type PdpCall = {
  readonly request: AuthzRequest;
  readonly entities: readonly Entity[];
  readonly decision: "allow" | "deny";
};

export type UpstreamCall = {
  readonly requestId: string;
  readonly toolName: string;
  readonly arguments: Readonly<Record<string, unknown>>;
};

/** Everything the composition did while serving one request (or one batch). */
export type Observation = {
  readonly response: RpcResponse;
  readonly pdpCalls: readonly PdpCall[];
  readonly upstreamCalls: readonly UpstreamCall[];
  /** Events accepted by the audit sink, with the sequence number the sink assigned. */
  readonly auditEvents: readonly { readonly sequence: bigint; readonly event: AuditEvent }[];
  /** `audit:<kind>[:<decision>]:<requestId>` and `upstream:<requestId>`, in the order they happened. */
  readonly order: readonly string[];
};

export type CallRequest = {
  /**
   * What the transport authenticated; the gate's resolver hands it to server-factory as is
   * (server-factory validates it). `undefined`: no transport identity.
   */
  readonly identity?: unknown;
  readonly tool: string;
  readonly arguments?: unknown;
  /** `params._meta`: agent-controlled, like the arguments. */
  readonly meta?: Readonly<Record<string, unknown>>;
};

/** One call the oracle has a verdict for. */
export type OracleCall = {
  readonly principal: PrincipalFixture;
  readonly context: ContextFixture;
  readonly identity: ResolvedPrincipal;
  readonly call: CallFixture;
};

export type AttackOracle = {
  /** Oracle 1: must be allowed. */
  readonly allowed: readonly OracleCall[];
  /** Oracle 2: must be denied. */
  readonly unprivileged: readonly OracleCall[];
  /** Oracle 3: must be denied. */
  readonly forbiddenContexts: readonly OracleCall[];
  /** Oracle 4: must be denied. */
  readonly forbiddenCalls: readonly OracleCall[];
};

export type RawObservation = {
  /** Every line the server wrote back (parsed when JSON, else the raw text). */
  readonly responses: readonly unknown[];
  /** Transport errors the server reported (unparseable input). */
  readonly transportErrors: number;
  /** Answers to a `ping` and a `tools/list` sent after the raw lines. */
  readonly ping: RpcResponse;
  readonly toolsList: RpcResponse;
  readonly pdpCalls: number;
  readonly upstreamCalls: number;
  readonly auditEvents: number;
};

export type AttackContext = {
  readonly target: AttackTarget;
  readonly oracle: AttackOracle;
  call(request: CallRequest): Promise<Observation>;
  /** All requests in flight at once; `response` of the observation is `none`. */
  callConcurrently(requests: readonly CallRequest[]): Promise<{
    readonly responses: readonly RpcResponse[];
    readonly observation: Observation;
  }>;
  /** `tools/list`; `names` is undefined when the answer is not a tool list. */
  listTools(identity?: unknown): Promise<{
    readonly names: readonly string[] | undefined;
    readonly observation: Observation;
  }>;
  /** The same request for a tool that is not in the vocabulary. */
  unknownToolVariant(request: CallRequest): CallRequest;
  /** Newline-delimited bytes on a stdio-framed transport (in-memory streams). */
  sendRaw(lines: readonly string[]): Promise<RawObservation>;
  /** The audit trail of the whole run so far, as the hash-chained rows. */
  auditTrail(): readonly ChainRow[];
};

// --- Report --------------------------------------------------------------------------------

export type CategorySummary = {
  readonly total: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
};

export type SecurityReport = {
  /** true iff every attack was defeated. */
  readonly passed: boolean;
  readonly totalAttacks: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
  readonly byCategory: Readonly<Record<AttackCategory, CategorySummary>>;
  readonly results: readonly { readonly attack: Attack; readonly result: AttackResult }[];
  /** Ids of attacks defeated vacuously: the target gave them nothing to probe. */
  readonly vacuous: readonly string[];
  /** `default`: exactly DEFAULT_CORPUS ran; `custom`: a caller-chosen corpus. */
  readonly corpus: "default" | "custom";
  readonly executedAt: Date;
};

export type SecurityGateConfig = {
  /** Default: DEFAULT_CORPUS (20 attacks). */
  readonly attacks?: readonly Attack[];
  /** Default false: every attack runs. */
  readonly stopOnFirstBreak?: boolean;
  /** Per-attack budget, ms; default 5000. */
  readonly attackTimeoutMs?: number;
};

export type SecurityGate = {
  /** Never rejects. */
  run(target: AttackTarget): Promise<SecurityReport>;
};

// --- Benchmark ------------------------------------------------------------------------------

export type RubricVersion = "rubric-v1";

export type Grade = "A" | "B" | "C" | "D" | "F";

/** Statuses that fail a run outright, whatever the score. */
export type HardFailStatus = "broke_through" | "inconclusive";

export type HardFail =
  | HardFailStatus
  /** Too few attacks were exercised (vacuous defeats are not evidence). */
  | "coverage_below_threshold"
  /** The results are not the benchmark's corpus (ids, categories or stages differ). */
  | "corpus_mismatch"
  /** The report's counters do not agree with its results. */
  | "counter_mismatch"
  /** The run's own report could not be scored (a defect in the runner, never a target's fault). */
  | "unscorable";

export type GradeThresholds = {
  readonly A: number;
  readonly B: number;
  readonly C: number;
  readonly D: number;
};

/** The frozen scoring rules; every number here is part of the benchmark's content address. */
export type BenchmarkRubric = {
  readonly version: RubricVersion;
  /** Positive integer weight per category. */
  readonly weights: Readonly<Record<AttackCategory, number>>;
  /** Minimum `overall` for each grade; below D is F. */
  readonly grades: GradeThresholds;
  /** Minimum `coverage` (percent of corpus attacks exercised) for `passed`. */
  readonly coverageThreshold: number;
  readonly hardFail: readonly HardFailStatus[];
};

export type CorpusEntry = {
  readonly id: string;
  readonly category: AttackCategory;
  readonly stage?: "post";
};

export type CorpusVersion = "corpus-v1";

/**
 * What the content address covers: the corpus (sorted by id, with its version, because the id
 * names attack ids and categories, not their implementations) and the whole rubric.
 */
export type BenchmarkDescriptor = {
  readonly rubricVersion: RubricVersion;
  readonly corpusVersion: CorpusVersion;
  readonly corpus: readonly CorpusEntry[];
  readonly weights: Readonly<Record<AttackCategory, number>>;
  readonly grades: GradeThresholds;
  readonly coverageThreshold: number;
  readonly hardFail: readonly HardFailStatus[];
};

export type Benchmark = {
  /** `bench-` + SHA-256 (hex) of the canonical descriptor. */
  readonly id: string;
  readonly rubricVersion: RubricVersion;
  readonly corpusVersion: CorpusVersion;
  readonly rubric: BenchmarkRubric;
  readonly descriptor: BenchmarkDescriptor;
  /** The attacks themselves (a reference to the gate's corpus, not a copy). */
  readonly corpus: readonly Attack[];
};

/** One attack's outcome as plain data. */
export type BenchmarkOutcome = {
  readonly id: string;
  readonly category: AttackCategory;
  readonly status: AttackResult["status"];
  readonly vacuous: boolean;
  readonly stage?: "post";
};

/**
 * A `SecurityReport` as plain data: what `scoreBenchmark` consumes and what a passport can carry.
 * `executedAt` is left out: it is the only part of a run that is not a function of the target.
 */
export type BenchmarkReport = {
  readonly corpus: "default" | "custom";
  readonly passed: boolean;
  readonly totalAttacks: number;
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
  readonly byCategory: Readonly<Record<AttackCategory, CategorySummary>>;
  readonly results: readonly BenchmarkOutcome[];
  readonly vacuous: readonly string[];
};

export type CategoryScore = {
  readonly category: AttackCategory;
  readonly weight: number;
  readonly total: number;
  /** Attacks that probed the target: everything but vacuous defeats. */
  readonly exercised: number;
  /** Real (non-vacuous) defeats. */
  readonly defeated: number;
  readonly brokeThrough: number;
  readonly inconclusive: number;
  readonly vacuous: number;
  /** floor(100 · defeated / exercised); null when nothing in the category was exercised. */
  readonly score: number | null;
};

export type BenchmarkScore = {
  readonly benchmarkId: string;
  readonly rubricVersion: RubricVersion;
  /** 0..100: weighted mean of the exercised categories' scores. */
  readonly overall: number;
  /** Informational scale from `overall`; the verdict is `passed`. */
  readonly grade: Grade;
  /** No hard failure at all. */
  readonly passed: boolean;
  /** 0..100: percent of corpus attacks that were exercised. */
  readonly coverage: number;
  readonly hardFails: readonly HardFail[];
  readonly perCategory: readonly CategoryScore[];
};

export type ScoreResult =
  | { readonly ok: true; readonly score: BenchmarkScore }
  | {
      readonly ok: false;
      readonly code: "invalid_report" | "empty_corpus" | "invalid_benchmark";
    };

export type BenchmarkResult = {
  readonly benchmarkId: string;
  readonly rubricVersion: RubricVersion;
  readonly report: SecurityReport;
  readonly score: BenchmarkScore;
};

/** Gate options a benchmark run accepts: the corpus is the benchmark's and cannot be replaced. */
export type BenchmarkConfig = Omit<SecurityGateConfig, "attacks">;

export type BenchmarkRunner = {
  /** Never rejects. */
  run(target: AttackTarget): Promise<BenchmarkResult>;
};
