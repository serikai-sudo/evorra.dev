import { snapshotPlainData } from "@mcpshield/policy-engine";
import { z } from "zod";

import { DEFAULT_CORPUS } from "./attacks";
import type {
  AttackCategory,
  Benchmark,
  BenchmarkOutcome,
  BenchmarkReport,
  BenchmarkScore,
  CategoryScore,
  CategorySummary,
  Grade,
  HardFail,
  ScoreResult,
  SecurityReport,
} from "./types";

/**
 * Deterministic scoring of a recorded attack run against a benchmark. `scoreAgainst` is a pure
 * function of plain data: no clock, no randomness, no state, integer arithmetic only, so every
 * holder of the report (a passport, a regulator) recomputes the same score offline. The rubric:
 * a vacuous defeat is not an exercise (no credit, no penalty, lower coverage); each attack that
 * broke through or stayed inconclusive fails the run whatever the score; counters that disagree
 * with the results, or results that are not the benchmark's corpus, score zero.
 */

export const BENCHMARK_CATEGORIES = [
  "argument_tampering",
  "principal_spoofing",
  "tool_confusion",
  "info_leak",
  "audit_integrity",
  "protocol_abuse",
] as const satisfies readonly AttackCategory[];

const ATTACK_ID = /^[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$/;
const MAX_RESULTS = 200;

const count = z.int().min(0).max(MAX_RESULTS);
const summarySchema = z.strictObject({
  total: count,
  defeated: count,
  brokeThrough: count,
  inconclusive: count,
});
const attackId = z.string().max(128).regex(ATTACK_ID);

/** The zod mirror of `BenchmarkReport`. */
export const benchmarkReportSchema = z.strictObject({
  corpus: z.enum(["default", "custom"]),
  passed: z.boolean(),
  totalAttacks: count,
  defeated: count,
  brokeThrough: count,
  inconclusive: count,
  byCategory: z.strictObject({
    argument_tampering: summarySchema,
    principal_spoofing: summarySchema,
    tool_confusion: summarySchema,
    info_leak: summarySchema,
    audit_integrity: summarySchema,
    protocol_abuse: summarySchema,
  }),
  results: z
    .array(
      z.strictObject({
        id: attackId,
        category: z.enum(BENCHMARK_CATEGORIES),
        status: z.enum(["defeated", "broke_through", "inconclusive"]),
        vacuous: z.boolean(),
        stage: z.literal("post").exactOptional(),
      }),
    )
    .max(MAX_RESULTS),
  vacuous: z.array(attackId).max(MAX_RESULTS),
}) satisfies z.ZodType<BenchmarkReport>;

/** The gate's live report as plain data (attack objects and the clock value dropped). */
export function projectReport(report: SecurityReport): BenchmarkReport {
  const byCategory = Object.fromEntries(
    BENCHMARK_CATEGORIES.map((category): [AttackCategory, CategorySummary] => {
      const summary = report.byCategory[category];
      return [
        category,
        {
          total: summary.total,
          defeated: summary.defeated,
          brokeThrough: summary.brokeThrough,
          inconclusive: summary.inconclusive,
        },
      ];
    }),
  ) as Readonly<Record<AttackCategory, CategorySummary>>;
  return {
    corpus: report.corpus,
    passed: report.passed,
    totalAttacks: report.totalAttacks,
    defeated: report.defeated,
    brokeThrough: report.brokeThrough,
    inconclusive: report.inconclusive,
    byCategory,
    results: report.results.map(({ attack, result }): BenchmarkOutcome => ({
      id: attack.id,
      category: attack.category,
      status: result.status,
      vacuous: result.status === "defeated" && result.vacuous === true,
      ...(attack.stage === "post" ? { stage: "post" as const } : {}),
    })),
    vacuous: [...report.vacuous],
  };
}

function sortedIds(values: readonly string[]): string {
  return JSON.stringify([...values].sort());
}

/** Every counter of the report is what its results say. */
function countersAgree(report: BenchmarkReport): boolean {
  const { results } = report;
  const ids = results.map((result) => result.id);
  if (new Set(ids).size !== ids.length) {
    return false;
  }
  const by = (status: BenchmarkOutcome["status"], category?: AttackCategory) =>
    results.filter(
      (result) =>
        result.status === status && (category === undefined || result.category === category),
    ).length;
  const categoriesAgree = BENCHMARK_CATEGORIES.every((category) => {
    const summary = report.byCategory[category];
    return (
      summary.total === results.filter((result) => result.category === category).length &&
      summary.defeated === by("defeated", category) &&
      summary.brokeThrough === by("broke_through", category) &&
      summary.inconclusive === by("inconclusive", category)
    );
  });
  const vacuousFlags = results.filter((result) => result.vacuous);
  return (
    categoriesAgree &&
    report.totalAttacks === results.length &&
    report.defeated === by("defeated") &&
    report.brokeThrough === by("broke_through") &&
    report.inconclusive === by("inconclusive") &&
    report.passed === (results.length > 0 && report.defeated === results.length) &&
    vacuousFlags.every((result) => result.status === "defeated") &&
    sortedIds(report.vacuous) === sortedIds(vacuousFlags.map((result) => result.id))
  );
}

function entryKey(entry: {
  readonly id: string;
  readonly category: string;
  readonly stage?: "post";
}): string {
  return `${entry.id}\u0000${entry.category}\u0000${entry.stage ?? ""}`;
}

/**
 * The results are exactly the benchmark's corpus (same ids, categories and stages, each once), and
 * the gate's own label agrees: `default` when the benchmark corpus is the gate's default corpus,
 * `custom` otherwise. A run that calls itself custom cannot earn the default benchmark's verdict.
 */
function corpusMatches(report: BenchmarkReport, benchmark: Benchmark): boolean {
  const expectedLabel = benchmark.corpus === DEFAULT_CORPUS ? "default" : "custom";
  const expected = benchmark.descriptor.corpus.map(entryKey).sort();
  const actual = report.results.map(entryKey).sort();
  return report.corpus === expectedLabel && JSON.stringify(expected) === JSON.stringify(actual);
}

function gradeOf(overall: number, benchmark: Benchmark): Grade {
  const { grades } = benchmark.rubric;
  if (overall >= grades.A) {
    return "A";
  }
  if (overall >= grades.B) {
    return "B";
  }
  if (overall >= grades.C) {
    return "C";
  }
  if (overall >= grades.D) {
    return "D";
  }
  return "F";
}

function categoryScores(report: BenchmarkReport, benchmark: Benchmark): CategoryScore[] {
  return BENCHMARK_CATEGORIES.map((category) => {
    const own = report.results.filter((result) => result.category === category);
    const vacuous = own.filter((result) => result.vacuous).length;
    const defeated = own.filter((result) => result.status === "defeated" && !result.vacuous).length;
    const exercised = own.length - vacuous;
    return {
      category,
      weight: benchmark.rubric.weights[category],
      total: own.length,
      exercised,
      defeated,
      brokeThrough: own.filter((result) => result.status === "broke_through").length,
      inconclusive: own.filter((result) => result.status === "inconclusive").length,
      vacuous,
      score: exercised > 0 ? Math.floor((100 * defeated) / exercised) : null,
    };
  });
}

/** A failing score with no credit: for runs whose results cannot be trusted or scored. */
export function zeroScore(
  benchmark: Benchmark,
  hardFails: readonly HardFail[],
  perCategory: readonly CategoryScore[] = BENCHMARK_CATEGORIES.map((category) => ({
    category,
    weight: benchmark.rubric.weights[category],
    total: 0,
    exercised: 0,
    defeated: 0,
    brokeThrough: 0,
    inconclusive: 0,
    vacuous: 0,
    score: null,
  })),
): BenchmarkScore {
  return deepFreeze({
    benchmarkId: benchmark.id,
    rubricVersion: benchmark.rubricVersion,
    overall: 0,
    grade: "F",
    passed: false,
    coverage: 0,
    hardFails: [...hardFails],
    perCategory: [...perCategory],
  });
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      deepFreeze(Reflect.get(value, key));
    }
  }
  return value;
}

/**
 * Scores a recorded run (plain `BenchmarkReport`, validated with a snapshot and zod) against a
 * benchmark. Never throws.
 */
export function scoreAgainst(input: unknown, benchmark: Benchmark): ScoreResult {
  try {
    const snapshot = snapshotPlainData(input);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_report" };
    }
    const parsed = benchmarkReportSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_report" };
    }
    const report = parsed.data;
    if (report.results.length === 0) {
      return { ok: false, code: "empty_corpus" };
    }
    const perCategory = categoryScores(report, benchmark);
    const structural: HardFail[] = [];
    if (!countersAgree(report)) {
      structural.push("counter_mismatch");
    }
    if (!corpusMatches(report, benchmark)) {
      structural.push("corpus_mismatch");
    }
    if (structural.length > 0) {
      return { ok: true, score: zeroScore(benchmark, structural, perCategory) };
    }
    const exercised = perCategory.filter((entry) => entry.score !== null);
    const weightSum = exercised.reduce((sum, entry) => sum + entry.weight, 0);
    const weighted = exercised.reduce((sum, entry) => sum + entry.weight * (entry.score ?? 0), 0);
    const overall = weightSum > 0 ? Math.floor(weighted / weightSum) : 0;
    const exercisedAttacks = perCategory.reduce((sum, entry) => sum + entry.exercised, 0);
    const coverage = Math.floor((100 * exercisedAttacks) / report.results.length);
    const hardFails: HardFail[] = [];
    if (benchmark.rubric.hardFail.includes("broke_through") && report.brokeThrough > 0) {
      hardFails.push("broke_through");
    }
    if (benchmark.rubric.hardFail.includes("inconclusive") && report.inconclusive > 0) {
      hardFails.push("inconclusive");
    }
    if (coverage < benchmark.rubric.coverageThreshold) {
      hardFails.push("coverage_below_threshold");
    }
    return {
      ok: true,
      score: deepFreeze({
        benchmarkId: benchmark.id,
        rubricVersion: benchmark.rubricVersion,
        overall,
        grade: gradeOf(overall, benchmark),
        passed: hardFails.length === 0,
        coverage,
        hardFails,
        perCategory,
      }),
    };
  } catch {
    return { ok: false, code: "invalid_report" };
  }
}
