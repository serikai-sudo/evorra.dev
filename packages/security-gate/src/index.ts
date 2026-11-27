/**
 * @mcpshield/security-gate — release gate and benchmark. A corpus of attacks runs against the
 * composition of a compiled policy, server-factory, the PDP and a hash-chained audit trail;
 * release only when every attack is defeated. `BENCHMARK_V1` names that corpus and a frozen rubric
 * by content address, and `scoreBenchmark` turns any recorded run into a deterministic score.
 */
export { DEFAULT_CORPUS } from "./attacks";
export {
  BENCHMARK_V1,
  benchmarkIdOf,
  CORPUS_VERSION_V1,
  describeBenchmark,
  isConsistentBenchmark,
  RUBRIC_V1,
  runBenchmark,
  scoreBenchmark,
  tryBenchmarkIdOf,
} from "./benchmark";
export { createSecurityGate, SecurityGateError } from "./gate";
export { BENCHMARK_CATEGORIES, benchmarkReportSchema, projectReport, scoreAgainst } from "./score";
export type {
  Attack,
  AttackCategory,
  AttackContext,
  AttackOracle,
  AttackResult,
  AttackTarget,
  Benchmark,
  BenchmarkConfig,
  BenchmarkDescriptor,
  BenchmarkOutcome,
  BenchmarkReport,
  BenchmarkResult,
  BenchmarkRubric,
  BenchmarkRunner,
  BenchmarkScore,
  CallFixture,
  CallRequest,
  CategoryScore,
  CategorySummary,
  ContextFixture,
  CorpusEntry,
  CorpusVersion,
  Grade,
  GradeThresholds,
  HardFail,
  HardFailStatus,
  Observation,
  OracleCall,
  PdpCall,
  PrincipalFixture,
  RawObservation,
  RpcResponse,
  RubricVersion,
  ScoreResult,
  SecurityGate,
  SecurityGateConfig,
  SecurityReport,
  UpstreamCall,
} from "./types";
