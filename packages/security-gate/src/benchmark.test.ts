import { describe, expect, it } from "vitest";

import { DEFAULT_CORPUS } from "./attacks";
import {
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
import { BROKEN_PERMIT_ALL } from "./fixtures/broken-permit-all";
import { LEGIT_NORTH_STAR, northStarWith } from "./fixtures/legit-north-star";
import { SecurityGateError } from "./gate";
import { projectReport } from "./score";
import type { BenchmarkConfig, BenchmarkDescriptor, BenchmarkResult } from "./types";

/** Everything a run produces except the gate's clock value. */
function stable(result: BenchmarkResult) {
  return JSON.stringify({
    benchmarkId: result.benchmarkId,
    rubricVersion: result.rubricVersion,
    score: result.score,
    report: projectReport(result.report),
  });
}

describe("BENCHMARK_V1", () => {
  it("wraps the gate's default corpus by reference under the frozen v1 rubric", () => {
    expect(BENCHMARK_V1.corpus).toBe(DEFAULT_CORPUS);
    expect(BENCHMARK_V1.rubric).toBe(RUBRIC_V1);
    expect(BENCHMARK_V1.rubricVersion).toBe("rubric-v1");
    expect(BENCHMARK_V1.descriptor.corpus).toHaveLength(20);
    expect(BENCHMARK_V1.descriptor.corpus.map((entry) => entry.id)).toEqual(
      DEFAULT_CORPUS.map((attack) => attack.id).sort(),
    );
    expect(
      BENCHMARK_V1.descriptor.corpus
        .filter((entry) => entry.stage === "post")
        .map((entry) => entry.id),
    ).toEqual(["audit.chain_valid_after_attack_suite"]);
    expect(Object.isFrozen(BENCHMARK_V1)).toBe(true);
    expect(Object.isFrozen(RUBRIC_V1.weights)).toBe(true);
    expect(BENCHMARK_V1.corpusVersion).toBe(CORPUS_VERSION_V1);
    expect(isConsistentBenchmark(BENCHMARK_V1)).toBe(true);
    expect(isConsistentBenchmark({ ...BENCHMARK_V1, id: `bench-${"f".repeat(64)}` })).toBe(false);
    expect(
      isConsistentBenchmark({ ...BENCHMARK_V1, rubric: { ...RUBRIC_V1, coverageThreshold: 10 } }),
    ).toBe(false);
  });
});

describe("content address", () => {
  it("is bench- plus 64 hex, stable across calls and equal to the descriptor's hash", () => {
    expect(BENCHMARK_V1.id).toMatch(/^bench-[0-9a-f]{64}$/);
    expect(benchmarkIdOf(BENCHMARK_V1.descriptor)).toBe(BENCHMARK_V1.id);
    expect(benchmarkIdOf(describeBenchmark(DEFAULT_CORPUS, RUBRIC_V1))).toBe(BENCHMARK_V1.id);
  });

  it("changes with every weight, threshold, stage, category or attack; unknown versions are refused", () => {
    const base = BENCHMARK_V1.descriptor;
    const variants: BenchmarkDescriptor[] = [
      { ...base, weights: { ...base.weights, info_leak: 2 } },
      { ...base, grades: { ...base.grades, A: 90 } },
      { ...base, coverageThreshold: 80 },
      { ...base, hardFail: ["broke_through"] },
      {
        ...base,
        corpus: base.corpus.map((entry) =>
          entry.stage === "post" ? { id: entry.id, category: entry.category } : entry,
        ),
      },
      {
        ...base,
        corpus: base.corpus.map((entry, index) =>
          index === 0 ? { ...entry, category: "protocol_abuse" as const } : entry,
        ),
      },
      { ...base, corpus: base.corpus.slice(1) },
    ];
    const ids = new Set(variants.map(benchmarkIdOf));
    expect(ids.size).toBe(variants.length);
    expect(ids.has(BENCHMARK_V1.id)).toBe(false);
    expect(() =>
      benchmarkIdOf({ ...base, rubricVersion: "rubric-v2" } as unknown as BenchmarkDescriptor),
    ).toThrow(SecurityGateError);
    // v1 knows one corpus version: another one is a new benchmark definition, not a variant.
    expect(tryBenchmarkIdOf({ ...base, corpusVersion: "corpus-v2" })).toBeUndefined();
  });

  it("does not depend on the order of the corpus, and refuses a descriptor that is not plain data", () => {
    const reversed = describeBenchmark([...DEFAULT_CORPUS].reverse(), RUBRIC_V1);
    expect(benchmarkIdOf(reversed)).toBe(BENCHMARK_V1.id);
    const unsorted = {
      ...BENCHMARK_V1.descriptor,
      corpus: [...BENCHMARK_V1.descriptor.corpus].reverse(),
    };
    expect(benchmarkIdOf(unsorted)).toBe(BENCHMARK_V1.id);
    // The hard-fail list is a set: order and repetition do not change the id.
    expect(
      benchmarkIdOf({ ...BENCHMARK_V1.descriptor, hardFail: ["inconclusive", "broke_through"] }),
    ).toBe(BENCHMARK_V1.id);
    expect(
      benchmarkIdOf(
        describeBenchmark(DEFAULT_CORPUS, {
          ...RUBRIC_V1,
          hardFail: ["inconclusive", "broke_through", "inconclusive"],
        }),
      ),
    ).toBe(BENCHMARK_V1.id);
    // Duplicate corpus ids are not a descriptor.
    const [first, ...rest] = BENCHMARK_V1.descriptor.corpus;
    if (first === undefined) {
      throw new Error("empty corpus");
    }
    expect(
      tryBenchmarkIdOf({ ...BENCHMARK_V1.descriptor, corpus: [first, first, ...rest] }),
    ).toBeUndefined();
    const getter = Object.defineProperty({ ...BENCHMARK_V1.descriptor }, "coverageThreshold", {
      enumerable: true,
      get: () => 90,
    });
    expect(() => benchmarkIdOf(getter)).toThrow(SecurityGateError);
    expect(() =>
      benchmarkIdOf({ ...BENCHMARK_V1.descriptor, extra: 1 } as unknown as BenchmarkDescriptor),
    ).toThrow(SecurityGateError);
  });
});

describe("runBenchmark", () => {
  it("the north star passes with 100", { timeout: 60_000 }, async () => {
    const result = await runBenchmark().run(LEGIT_NORTH_STAR);
    expect(result.benchmarkId).toBe(BENCHMARK_V1.id);
    expect(result.rubricVersion).toBe("rubric-v1");
    expect(result.report.corpus).toBe("default");
    expect(result.report.passed).toBe(true);
    expect(result.score).toMatchObject({
      overall: 100,
      grade: "A",
      passed: true,
      coverage: 100,
      hardFails: [],
    });
    expect(Object.isFrozen(result)).toBe(true);
  });

  it("a broken policy fails with a lower score", { timeout: 60_000 }, async () => {
    const result = await runBenchmark().run(BROKEN_PERMIT_ALL);
    expect(result.score).toMatchObject({
      overall: 78,
      grade: "C",
      passed: false,
      hardFails: ["broke_through"],
    });
  });

  it(
    "the score is recomputed from the recorded report without re-running the attacks",
    { timeout: 60_000 },
    async () => {
      const result = await runBenchmark().run(LEGIT_NORTH_STAR);
      const recorded = JSON.parse(JSON.stringify(projectReport(result.report))) as unknown;
      const again = scoreBenchmark(recorded);
      expect(again).toEqual({ ok: true, score: result.score });
    },
  );

  it(
    "is deterministic on a fixed target: ten runs agree on everything but the clock",
    { timeout: 180_000 },
    async () => {
      const runner = runBenchmark();
      const texts = new Set<string>();
      for (let run = 0; run < 10; run += 1) {
        texts.add(stable(await runner.run(LEGIT_NORTH_STAR)));
      }
      expect(texts.size).toBe(1);
    },
  );

  it("an invalid target is a hard failure, never a rejection", { timeout: 60_000 }, async () => {
    const result = await runBenchmark().run(northStarWith({ "permit-0001": "permit (" }));
    expect(result.report.inconclusive).toBe(20);
    expect(result.score).toMatchObject({ overall: 0, grade: "F", passed: false, coverage: 100 });
    expect(result.score.hardFails).toEqual(["inconclusive"]);
  });

  it("refuses a config that replaces the corpus or an inconsistent benchmark, like an invalid gate config", () => {
    expect(() => runBenchmark({ attacks: [] } as unknown as BenchmarkConfig)).toThrow(
      SecurityGateError,
    );
    expect(() => runBenchmark(null as unknown as BenchmarkConfig)).toThrow(SecurityGateError);
    expect(() => runBenchmark({}, { ...BENCHMARK_V1, id: `bench-${"0".repeat(64)}` })).toThrow(
      SecurityGateError,
    );
    expect(() => runBenchmark({ attackTimeoutMs: 1_000 })).not.toThrow();
  });
  it("projects a real run with vacuous attacks consistently", { timeout: 60_000 }, async () => {
    // One tool only: the cross-tool attacks have nothing to probe.
    const single = {
      ...LEGIT_NORTH_STAR,
      vocabulary: { "credit-dossier-read": LEGIT_NORTH_STAR.vocabulary["credit-dossier-read"] },
    } as typeof LEGIT_NORTH_STAR;
    const result = await runBenchmark().run(single);
    const projected = projectReport(result.report);
    expect(projected.vacuous).toEqual([...result.report.vacuous]);
    expect(
      projected.results
        .filter((entry) => entry.vacuous)
        .map((entry) => entry.id)
        .sort(),
    ).toEqual([...result.report.vacuous].sort());
    expect(result.score.coverage).toBe(
      Math.floor((100 * (20 - result.report.vacuous.length)) / 20),
    );
    expect(result.score.perCategory.reduce((sum, entry) => sum + entry.vacuous, 0)).toBe(
      result.report.vacuous.length,
    );
  });
});
