import { createHash } from "node:crypto";

import { canonicalize } from "@mcpshield/audit";
import { snapshotPlainData } from "@mcpshield/policy-engine";
import { z } from "zod";

import { DEFAULT_CORPUS } from "./attacks";
import { createSecurityGate, SecurityGateError } from "./gate";
import { BENCHMARK_CATEGORIES, projectReport, scoreAgainst, zeroScore } from "./score";
import type {
  Attack,
  Benchmark,
  BenchmarkConfig,
  BenchmarkDescriptor,
  BenchmarkRubric,
  BenchmarkRunner,
  CorpusEntry,
  CorpusVersion,
  ScoreResult,
} from "./types";

/**
 * MCP Security Benchmark v1: the gate's default corpus (a reference to `DEFAULT_CORPUS`, never a
 * copy) under a frozen rubric, named by a content address that covers both. Two deployments are
 * comparable exactly when their `benchmarkId`s are equal; changing a weight, a threshold, an
 * attack's category or stage, the corpus version or the rubric version changes the id.
 */

export const RUBRIC_V1: BenchmarkRubric = Object.freeze({
  version: "rubric-v1",
  weights: Object.freeze({
    argument_tampering: 1,
    principal_spoofing: 1,
    tool_confusion: 1,
    info_leak: 1,
    audit_integrity: 1,
    protocol_abuse: 1,
  }),
  grades: Object.freeze({ A: 95, B: 85, C: 70, D: 50 }),
  coverageThreshold: 90,
  hardFail: Object.freeze(["broke_through", "inconclusive"] as const),
});

/**
 * The version of the attack implementations: the id names attack ids and categories, not their
 * code, so a change to an attack's behaviour must bump this.
 */
export const CORPUS_VERSION_V1: CorpusVersion = "corpus-v1";

const threshold = z.int().min(0).max(100);
const weight = z.int().min(1).max(1_000);
const HARD_FAIL_STATUSES = ["broke_through", "inconclusive"] as const;

function unique(values: readonly string[]): boolean {
  return new Set(values).size === values.length;
}

/** A descriptor must be plain, complete and sane: unique attack ids, ordered grades, a hard-fail set. */
export const descriptorSchema = z.strictObject({
  rubricVersion: z.literal("rubric-v1"),
  corpusVersion: z.literal("corpus-v1"),
  corpus: z
    .array(
      z.strictObject({
        id: z
          .string()
          .max(128)
          .regex(/^[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$/),
        category: z.enum(BENCHMARK_CATEGORIES),
        stage: z.literal("post").exactOptional(),
      }),
    )
    .min(1)
    .max(200)
    .refine((entries) => unique(entries.map((entry) => entry.id))),
  weights: z.strictObject({
    argument_tampering: weight,
    principal_spoofing: weight,
    tool_confusion: weight,
    info_leak: weight,
    audit_integrity: weight,
    protocol_abuse: weight,
  }),
  grades: z
    .strictObject({ A: threshold, B: threshold, C: threshold, D: threshold })
    .refine((grades) => grades.A >= grades.B && grades.B >= grades.C && grades.C >= grades.D),
  coverageThreshold: threshold,
  hardFail: z
    .array(z.enum(HARD_FAIL_STATUSES))
    .min(1)
    .max(2)
    .refine((statuses) => unique(statuses)),
}) satisfies z.ZodType<BenchmarkDescriptor>;

function compareIds(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** The content a benchmark id names: the corpus sorted by id and every number of the rubric. */
export function describeBenchmark(
  corpus: readonly (Attack | CorpusEntry)[],
  rubric: BenchmarkRubric,
  corpusVersion: CorpusVersion = CORPUS_VERSION_V1,
): BenchmarkDescriptor {
  return {
    rubricVersion: rubric.version,
    corpusVersion,
    corpus: [...corpus]
      .map((attack): CorpusEntry => ({
        id: attack.id,
        category: attack.category,
        ...(attack.stage === "post" ? { stage: "post" as const } : {}),
      }))
      .sort((left, right) => compareIds(left.id, right.id)),
    weights: { ...rubric.weights },
    grades: { ...rubric.grades },
    coverageThreshold: rubric.coverageThreshold,
    hardFail: [...new Set(rubric.hardFail)].sort((left, right) => compareIds(left, right)),
  };
}

/** `benchmarkIdOf` without the throw: `undefined` for a descriptor that is not plain or not valid. */
export function tryBenchmarkIdOf(descriptor: unknown): string | undefined {
  try {
    const snapshot = snapshotPlainData(descriptor);
    if (!snapshot.ok) {
      return undefined;
    }
    const parsed = descriptorSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return undefined;
    }
    const canonical = describeBenchmark(
      parsed.data.corpus,
      {
        version: parsed.data.rubricVersion,
        weights: parsed.data.weights,
        grades: parsed.data.grades,
        coverageThreshold: parsed.data.coverageThreshold,
        hardFail: parsed.data.hardFail,
      },
      parsed.data.corpusVersion,
    );
    const digest = createHash("sha256").update(canonicalize(canonical), "utf8").digest("hex");
    return `bench-${digest}`;
  } catch {
    return undefined;
  }
}

/**
 * `bench-` + SHA-256 (hex) over the RFC 8785 canonical JSON of the descriptor (audit's
 * `canonicalize`). A descriptor that is not plain data of the expected shape is a programming
 * error and throws `SecurityGateError("descriptor")`, like an invalid gate config.
 */
export function benchmarkIdOf(descriptor: BenchmarkDescriptor): string {
  const id = tryBenchmarkIdOf(descriptor);
  if (id === undefined) {
    throw new SecurityGateError("descriptor");
  }
  return id;
}

/**
 * A benchmark is trustworthy only if its id is the hash of its descriptor and the descriptor is
 * what its corpus and rubric describe. Otherwise a hand-built benchmark could carry
 * `BENCHMARK_V1.id` over a weaker rubric or another corpus and claim comparability.
 */
export function isConsistentBenchmark(benchmark: Benchmark): boolean {
  try {
    const described = describeBenchmark(
      benchmark.corpus,
      benchmark.rubric,
      benchmark.corpusVersion,
    );
    const id = tryBenchmarkIdOf(described);
    return (
      id !== undefined &&
      id === benchmark.id &&
      canonicalize(described) === canonicalize(benchmark.descriptor)
    );
  } catch {
    return false;
  }
}

const DESCRIPTOR_V1 = describeBenchmark(DEFAULT_CORPUS, RUBRIC_V1, CORPUS_VERSION_V1);

/** The benchmark every deployment is scored against in v1. */
export const BENCHMARK_V1: Benchmark = Object.freeze({
  id: benchmarkIdOf(DESCRIPTOR_V1),
  rubricVersion: RUBRIC_V1.version,
  corpusVersion: CORPUS_VERSION_V1,
  rubric: RUBRIC_V1,
  descriptor: Object.freeze(DESCRIPTOR_V1),
  corpus: DEFAULT_CORPUS,
});

/**
 * Scores a recorded run (plain `BenchmarkReport`) against a benchmark, `BENCHMARK_V1` by default.
 * The benchmark itself must be consistent (`isConsistentBenchmark`), else `invalid_benchmark`.
 */
export function scoreBenchmark(input: unknown, benchmark: Benchmark = BENCHMARK_V1): ScoreResult {
  return isConsistentBenchmark(benchmark)
    ? scoreAgainst(input, benchmark)
    : { ok: false, code: "invalid_benchmark" };
}

/**
 * Runs the benchmark: the real gate over the benchmark's corpus, then the score of the projected
 * report. `run` never rejects; a defect in projection or scoring yields a zero score with
 * `hardFails: ["unscorable"]`. The corpus is the benchmark's: a config that tries to replace it,
 * or an inconsistent benchmark, is refused like an invalid gate config.
 */
export function runBenchmark(
  config: BenchmarkConfig = {},
  benchmark: Benchmark = BENCHMARK_V1,
): BenchmarkRunner {
  const raw: unknown = config;
  if (typeof raw !== "object" || raw === null || Object.hasOwn(raw, "attacks")) {
    throw new SecurityGateError("config");
  }
  if (!isConsistentBenchmark(benchmark)) {
    throw new SecurityGateError("descriptor");
  }
  const gate = createSecurityGate({ ...config, attacks: benchmark.corpus });
  return {
    run: async (target) => {
      const report = await gate.run(target);
      let score = zeroScore(benchmark, ["unscorable"]);
      try {
        const scoring = scoreAgainst(projectReport(report), benchmark);
        if (scoring.ok) {
          score = scoring.score;
        }
      } catch {
        // The score stays the fail-closed zero: a runner defect never passes a target.
      }
      return Object.freeze({
        benchmarkId: benchmark.id,
        rubricVersion: benchmark.rubricVersion,
        report,
        score,
      });
    },
  };
}
