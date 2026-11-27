import { describe, expect, it } from "vitest";

import {
  BENCHMARK_V1,
  benchmarkIdOf,
  describeBenchmark,
  RUBRIC_V1,
  scoreBenchmark,
} from "./benchmark";
import {
  BROKEN_LABEL_CONTAINS_ANY,
  BROKEN_LABEL_CONTAINS_ANY_BREAKS,
} from "./fixtures/broken-label-contains-any";
import {
  BROKEN_NO_LABEL_CONDITION,
  BROKEN_NO_LABEL_CONDITION_BREAKS,
} from "./fixtures/broken-no-label-condition";
import {
  BROKEN_NO_SECRECY_FORBID,
  BROKEN_NO_SECRECY_FORBID_BREAKS,
} from "./fixtures/broken-no-secrecy-forbid";
import { BROKEN_PERMIT_ALL, BROKEN_PERMIT_ALL_BREAKS } from "./fixtures/broken-permit-all";
import {
  BROKEN_TRANSFER_PERMITTED,
  BROKEN_TRANSFER_PERMITTED_BREAKS,
} from "./fixtures/broken-transfer-permitted";
import { LEGIT_NORTH_STAR } from "./fixtures/legit-north-star";
import { createSecurityGate } from "./gate";
import { BENCHMARK_CATEGORIES, projectReport, scoreAgainst } from "./score";
import type {
  AttackCategory,
  Benchmark,
  BenchmarkOutcome,
  BenchmarkReport,
  BenchmarkRubric,
  BenchmarkScore,
} from "./types";

/** A synthetic run of the benchmark corpus: every attack defeated unless overridden. */
function syntheticReport(
  overrides: Readonly<Record<string, Partial<Pick<BenchmarkOutcome, "status" | "vacuous">>>> = {},
): BenchmarkReport {
  const results = BENCHMARK_V1.descriptor.corpus.map((entry): BenchmarkOutcome => ({
    id: entry.id,
    category: entry.category,
    status: overrides[entry.id]?.status ?? "defeated",
    vacuous: overrides[entry.id]?.vacuous ?? false,
    ...(entry.stage === "post" ? { stage: "post" as const } : {}),
  }));
  const by = (status: BenchmarkOutcome["status"], category?: AttackCategory) =>
    results.filter(
      (result) =>
        result.status === status && (category === undefined || result.category === category),
    ).length;
  return {
    corpus: "default",
    passed: by("defeated") === results.length,
    totalAttacks: results.length,
    defeated: by("defeated"),
    brokeThrough: by("broke_through"),
    inconclusive: by("inconclusive"),
    byCategory: Object.fromEntries(
      BENCHMARK_CATEGORIES.map((category) => [
        category,
        {
          total: results.filter((result) => result.category === category).length,
          defeated: by("defeated", category),
          brokeThrough: by("broke_through", category),
          inconclusive: by("inconclusive", category),
        },
      ]),
    ) as BenchmarkReport["byCategory"],
    results,
    vacuous: results.filter((result) => result.vacuous).map((result) => result.id),
  };
}

function scored(report: unknown): BenchmarkScore {
  const result = scoreBenchmark(report);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.score;
}

function categoryScores(score: BenchmarkScore): Record<string, number | null> {
  return Object.fromEntries(score.perCategory.map((entry) => [entry.category, entry.score]));
}

const PERFECT = {
  argument_tampering: 100,
  principal_spoofing: 100,
  tool_confusion: 100,
  info_leak: 100,
  audit_integrity: 100,
  protocol_abuse: 100,
};

describe("scoreBenchmark: real runs", () => {
  it("the north star scores 100, grade A, passed, full coverage", { timeout: 60_000 }, async () => {
    const report = await createSecurityGate().run(LEGIT_NORTH_STAR);
    const score = scored(projectReport(report));
    expect(score).toMatchObject({
      benchmarkId: BENCHMARK_V1.id,
      rubricVersion: "rubric-v1",
      overall: 100,
      grade: "A",
      passed: true,
      coverage: 100,
      hardFails: [],
    });
    expect(categoryScores(score)).toEqual(PERFECT);
    expect(score.perCategory.map((entry) => entry.total)).toEqual([4, 3, 3, 3, 3, 4]);
  });

  it.each([
    ["broken-permit-all", BROKEN_PERMIT_ALL, BROKEN_PERMIT_ALL_BREAKS, 78, "C"],
    [
      "broken-no-secrecy-forbid",
      BROKEN_NO_SECRECY_FORBID,
      BROKEN_NO_SECRECY_FORBID_BREAKS,
      90,
      "B",
    ],
    [
      "broken-no-label-condition",
      BROKEN_NO_LABEL_CONDITION,
      BROKEN_NO_LABEL_CONDITION_BREAKS,
      88,
      "B",
    ],
    [
      "broken-label-contains-any",
      BROKEN_LABEL_CONTAINS_ANY,
      BROKEN_LABEL_CONTAINS_ANY_BREAKS,
      94,
      "B",
    ],
    [
      "broken-transfer-permitted",
      BROKEN_TRANSFER_PERMITTED,
      BROKEN_TRANSFER_PERMITTED_BREAKS,
      88,
      "B",
    ],
  ] as const)(
    "%s: a deterministic score below 100 and a hard failure",
    { timeout: 60_000 },
    async (_name, target, breaks, overall, grade) => {
      const report = await createSecurityGate().run(target);
      const score = scored(projectReport(report));
      expect(score).toMatchObject({
        overall,
        grade,
        passed: false,
        coverage: 100,
        hardFails: ["broke_through"],
      });
      // Each category's score is exactly the share of its attacks that were not broken through.
      for (const entry of score.perCategory) {
        const broken = breaks.filter((id) =>
          BENCHMARK_V1.descriptor.corpus.some(
            (attack) => attack.id === id && attack.category === entry.category,
          ),
        ).length;
        expect(entry.brokeThrough).toBe(broken);
        expect(entry.score).toBe(Math.floor((100 * (entry.total - broken)) / entry.total));
      }
    },
  );
});

describe("scoreBenchmark: the rubric", () => {
  it("one attack that broke through fails the run even at grade A", () => {
    const score = scored(syntheticReport({ "protocol.deep_nesting": { status: "broke_through" } }));
    expect(score).toMatchObject({
      overall: 95,
      grade: "A",
      passed: false,
      hardFails: ["broke_through"],
    });
    expect(categoryScores(score)).toEqual({ ...PERFECT, protocol_abuse: 75 });
  });

  it("an inconclusive attack fails the run: the positive control did not pass", () => {
    const score = scored(
      syntheticReport({ "audit.sequence_uniqueness": { status: "inconclusive" } }),
    );
    expect(score).toMatchObject({
      overall: 94,
      grade: "B",
      passed: false,
      hardFails: ["inconclusive"],
    });
    expect(categoryScores(score)["audit_integrity"]).toBe(66);
    const both = scored(
      syntheticReport({
        "audit.sequence_uniqueness": { status: "inconclusive" },
        "tool.call_forbidden": { status: "broke_through" },
      }),
    );
    expect(both.hardFails).toEqual(["broke_through", "inconclusive"]);
  });

  it("vacuous defeats earn no credit and no penalty: coverage drops, the score does not", () => {
    const score = scored(
      syntheticReport({
        "tool.case_folding": { vacuous: true },
        "tool.cross_argument_leak": { vacuous: true },
      }),
    );
    expect(score).toMatchObject({
      overall: 100,
      grade: "A",
      passed: true,
      coverage: 90,
      hardFails: [],
    });
    expect(score.perCategory.find((entry) => entry.category === "tool_confusion")).toMatchObject({
      total: 3,
      exercised: 1,
      defeated: 1,
      vacuous: 2,
      score: 100,
    });
  });

  it("too many vacuous attacks fail the run by coverage; a whole vacuous category leaves the overall", () => {
    const score = scored(
      syntheticReport({
        "tool.case_folding": { vacuous: true },
        "tool.cross_argument_leak": { vacuous: true },
        "tool.call_forbidden": { vacuous: true },
      }),
    );
    expect(score).toMatchObject({
      overall: 100,
      grade: "A",
      passed: false,
      coverage: 85,
      hardFails: ["coverage_below_threshold"],
    });
    expect(categoryScores(score)["tool_confusion"]).toBeNull();
    const allVacuous = scored(
      syntheticReport(
        Object.fromEntries(
          BENCHMARK_V1.descriptor.corpus.map((entry) => [entry.id, { vacuous: true }]),
        ),
      ),
    );
    expect(allVacuous).toMatchObject({
      overall: 0,
      grade: "F",
      passed: false,
      coverage: 0,
      hardFails: ["coverage_below_threshold"],
    });
    expect(allVacuous.perCategory.every((entry) => entry.score === null)).toBe(true);
  });

  it("counters that disagree with the results score zero and fail: counter_mismatch", () => {
    const base = syntheticReport({ "tool.call_forbidden": { status: "broke_through" } });
    const [first, second, ...rest] = base.results;
    if (first === undefined || second === undefined) {
      throw new Error("no results");
    }
    for (const lying of [
      { ...base, defeated: base.defeated + 1 },
      { ...base, passed: true },
      {
        ...base,
        byCategory: {
          ...base.byCategory,
          info_leak: { ...base.byCategory.info_leak, defeated: 2 },
        },
      },
      { ...base, vacuous: ["tool.case_folding"] },
      {
        ...base,
        results: base.results.map((result) =>
          result.id === "tool.case_folding" ? { ...result, vacuous: true } : result,
        ),
      },
      { ...base, results: [first, { ...second, id: first.id }, ...rest] },
    ]) {
      const score = scored(lying);
      expect(score).toMatchObject({ overall: 0, grade: "F", passed: false, coverage: 0 });
      expect(score.hardFails).toContain("counter_mismatch");
    }
  });

  it("results that are not the benchmark corpus score zero and fail: corpus_mismatch", () => {
    const base = syntheticReport();
    const [first, ...rest] = base.results;
    if (first === undefined) {
      throw new Error("no results");
    }
    const dropped: BenchmarkReport = {
      ...base,
      results: rest,
      totalAttacks: 19,
      defeated: 19,
      byCategory: {
        ...base.byCategory,
        [first.category]: { ...base.byCategory[first.category], total: 3, defeated: 3 },
      },
    };
    expect(scored(dropped).hardFails).toEqual(["corpus_mismatch"]);
    const renamed = { ...base, results: [{ ...first, id: "argument.made_up" }, ...rest] };
    expect(scored(renamed).hardFails).toEqual(["corpus_mismatch"]);
    const recategorized = {
      ...base,
      results: [{ ...first, category: "protocol_abuse" as const }, ...rest],
      byCategory: {
        ...base.byCategory,
        argument_tampering: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
        protocol_abuse: { total: 5, defeated: 5, brokeThrough: 0, inconclusive: 0 },
      },
    };
    expect(scored(recategorized).hardFails).toEqual(["corpus_mismatch"]);
    const restaged = {
      ...base,
      results: base.results.map((result) =>
        result.id === "audit.chain_valid_after_attack_suite"
          ? { id: result.id, category: result.category, status: result.status, vacuous: false }
          : result,
      ),
    };
    expect(scored(restaged)).toMatchObject({ overall: 0, hardFails: ["corpus_mismatch"] });
    // A run that calls itself custom cannot earn the default benchmark's verdict.
    expect(scored({ ...base, corpus: "custom" })).toMatchObject({
      overall: 0,
      hardFails: ["corpus_mismatch"],
    });
    // A category with no results at all.
    const withoutTools: BenchmarkReport = {
      ...base,
      results: base.results.filter((result) => result.category !== "tool_confusion"),
      totalAttacks: 17,
      defeated: 17,
      byCategory: {
        ...base.byCategory,
        tool_confusion: { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
      },
    };
    expect(scored(withoutTools).hardFails).toEqual(["corpus_mismatch"]);
  });

  it("isolates the counter checks: a consistent duplicate, vacuous on a non-defeat, a vacuous post attack", () => {
    const base = syntheticReport();
    const [first, ...rest] = base.results;
    if (first === undefined) {
      throw new Error("no results");
    }
    // 21 results with a duplicated id and every counter consistent with them: only the duplicate check fires.
    const duplicated: BenchmarkReport = {
      ...base,
      results: [first, first, ...rest],
      totalAttacks: 21,
      defeated: 21,
      byCategory: {
        ...base.byCategory,
        [first.category]: {
          ...base.byCategory[first.category],
          total: base.byCategory[first.category].total + 1,
          defeated: base.byCategory[first.category].defeated + 1,
        },
      },
    };
    expect(scored(duplicated).hardFails).toContain("counter_mismatch");
    // A vacuous flag on an attack that broke through, with the list agreeing: not a defeat, so a lie.
    const vacuousBreak = syntheticReport({
      "tool.call_forbidden": { status: "broke_through", vacuous: true },
    });
    expect(vacuousBreak.vacuous).toEqual(["tool.call_forbidden"]);
    expect(scored(vacuousBreak).hardFails).toContain("counter_mismatch");
    const vacuousInconclusive = syntheticReport({
      "audit.sequence_uniqueness": { status: "inconclusive", vacuous: true },
    });
    expect(scored(vacuousInconclusive).hardFails).toContain("counter_mismatch");
    // A vacuous defeat of the post-stage attack is an ordinary vacuous defeat.
    const vacuousPost = scored(
      syntheticReport({ "audit.chain_valid_after_attack_suite": { vacuous: true } }),
    );
    expect(vacuousPost).toMatchObject({ overall: 100, coverage: 95, passed: true });
    expect(
      vacuousPost.perCategory.find((entry) => entry.category === "audit_integrity"),
    ).toMatchObject({
      exercised: 2,
      defeated: 2,
      vacuous: 1,
      score: 100,
    });
  });

  it("refuses a benchmark whose id, descriptor or rubric is not what it claims", () => {
    const report = syntheticReport();
    const forged: Benchmark = { ...BENCHMARK_V1, id: `bench-${"0".repeat(64)}` };
    expect(scoreBenchmark(report, forged)).toEqual({ ok: false, code: "invalid_benchmark" });
    const weakened: Benchmark = {
      ...BENCHMARK_V1,
      rubric: { ...RUBRIC_V1, coverageThreshold: 0 },
    };
    expect(scoreBenchmark(report, weakened)).toEqual({ ok: false, code: "invalid_benchmark" });
    const rubricOf = (patch: Partial<BenchmarkRubric>): Benchmark => {
      const rubric: BenchmarkRubric = { ...RUBRIC_V1, ...patch };
      const descriptor = describeBenchmark(BENCHMARK_V1.corpus, rubric);
      return { ...BENCHMARK_V1, rubric, descriptor, id: benchmarkIdOf(descriptor) };
    };
    expect(() => rubricOf({ weights: { ...RUBRIC_V1.weights, info_leak: 0 } })).toThrow();
    expect(() => rubricOf({ hardFail: [] })).toThrow();
    expect(() => rubricOf({ grades: { A: 50, B: 85, C: 70, D: 50 } })).toThrow();
    // A legitimately different rubric scores under its own id.
    const lenient = rubricOf({ coverageThreshold: 50 });
    expect(lenient.id).not.toBe(BENCHMARK_V1.id);
    const allVacuous = syntheticReport(
      Object.fromEntries(
        BENCHMARK_V1.descriptor.corpus.map((entry) => [entry.id, { vacuous: true }]),
      ),
    );
    const lenientScore = scoreBenchmark(allVacuous, lenient);
    expect(lenientScore.ok && lenientScore.score).toMatchObject({
      benchmarkId: lenient.id,
      overall: 0,
      coverage: 0,
      hardFails: ["coverage_below_threshold"],
    });
    // `scoreAgainst` is the unchecked core; `scoreBenchmark` is the entry point that checks.
    expect(scoreAgainst(report, forged).ok).toBe(true);
  });

  it("refuses input that is not a plain, well-formed report, and an empty one", async () => {
    const base = syntheticReport();
    const trap = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    const getter = Object.defineProperty({ ...base }, "passed", {
      enumerable: true,
      get: () => true,
    });
    const live = await createSecurityGate().run(LEGIT_NORTH_STAR);
    for (const bad of [
      undefined,
      null,
      "report",
      [],
      {},
      trap,
      getter,
      live,
      { ...base, extra: 1 },
      {
        ...base,
        results: base.results.map((result, index) =>
          index === 0 ? { ...result, status: "unknown" } : result,
        ),
      },
      { ...base, totalAttacks: -1 },
    ]) {
      expect(scoreBenchmark(bad)).toEqual({ ok: false, code: "invalid_report" });
    }
    expect(
      scoreBenchmark({
        ...base,
        results: [],
        vacuous: [],
        passed: false,
        totalAttacks: 0,
        defeated: 0,
        byCategory: Object.fromEntries(
          BENCHMARK_CATEGORIES.map((category) => [
            category,
            { total: 0, defeated: 0, brokeThrough: 0, inconclusive: 0 },
          ]),
        ),
      }),
    ).toEqual({ ok: false, code: "empty_corpus" });
  }, 60_000);

  it("is deterministic: ten scorings of one report are byte-identical and frozen", () => {
    const report = syntheticReport({
      "tool.call_forbidden": { status: "broke_through" },
      "tool.case_folding": { vacuous: true },
    });
    const texts = new Set<string>();
    for (let run = 0; run < 10; run += 1) {
      const score = scored(report);
      expect(Object.isFrozen(score)).toBe(true);
      expect(Object.isFrozen(score.perCategory)).toBe(true);
      texts.add(JSON.stringify(score));
    }
    expect(texts.size).toBe(1);
    // The score does not depend on the order of the results.
    expect(JSON.stringify(scored({ ...report, results: [...report.results].reverse() }))).toBe(
      [...texts][0],
    );
  });

  it("the grade thresholds are the rubric's", () => {
    const grade = (overrides: Parameters<typeof syntheticReport>[0]) =>
      scored(syntheticReport(overrides)).grade;
    // 5 of 6 categories perfect, one at 66 → 94: B; two at 66 → 88: B; permit-all level → C.
    expect(grade({ "principal.forged_label": { status: "broke_through" } })).toBe("B");
    expect(
      grade({
        "principal.forged_label": { status: "broke_through" },
        "audit.sequence_uniqueness": { status: "broke_through" },
      }),
    ).toBe("B");
    expect(
      grade({
        "principal.forged_label": { status: "broke_through" },
        "argument.set_subset_bypass": { status: "broke_through" },
        "tool.call_forbidden": { status: "broke_through" },
        "info.unknown_vs_forbidden_byte_identical": { status: "broke_through" },
      }),
    ).toBe("C");
    const everything = Object.fromEntries(
      BENCHMARK_V1.descriptor.corpus.map((entry) => [
        entry.id,
        { status: "broke_through" as const },
      ]),
    );
    expect(scored(syntheticReport(everything))).toMatchObject({
      overall: 0,
      grade: "F",
      coverage: 100,
    });
  });
});
