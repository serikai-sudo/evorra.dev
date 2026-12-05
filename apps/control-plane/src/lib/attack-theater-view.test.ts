import {
  BENCHMARK_CATEGORIES,
  DEFAULT_CORPUS,
  scoreBenchmark,
  type AttackCategory,
  type BenchmarkOutcome,
  type BenchmarkReport,
  type CategorySummary,
} from "@mcpshield/security-gate";
import { describe, expect, it } from "vitest";

import {
  arcDash,
  ATTACK_COPY,
  CATEGORY_LABEL,
  CATEGORY_ORDER,
  HARD_FAIL_TEXT,
  resultsAreForVersion,
  RUN_REFUSAL_TEXT,
  theaterView,
} from "./attack-theater-view";
import { SAMPLE_REQUIREMENT } from "./fixtures";
import type { AttackRunRecord, AttackRunUnavailable } from "./live-attacks";

/**
 * The view model of the Attack Theater, held against the gate's own corpus and rubric: every
 * attack has a sentence, the categories come in the rubric's order, and a run that did not pass
 * is drawn as what it is.
 */

type Outcome = BenchmarkOutcome["status"] | "vacuous";

/** A recorded run of the default corpus with the given outcomes (every other attack defeated). */
function recordOf(outcomes: Readonly<Record<string, Outcome>> = {}): AttackRunRecord {
  const results: BenchmarkOutcome[] = DEFAULT_CORPUS.map((attack) => {
    const outcome = outcomes[attack.id] ?? "defeated";
    return {
      id: attack.id,
      category: attack.category,
      status: outcome === "vacuous" ? "defeated" : outcome,
      vacuous: outcome === "vacuous",
      ...(attack.stage === "post" ? { stage: "post" as const } : {}),
    };
  });
  const byCategory = Object.fromEntries(
    BENCHMARK_CATEGORIES.map((category): [AttackCategory, CategorySummary] => {
      const own = results.filter((result) => result.category === category);
      return [
        category,
        {
          total: own.length,
          defeated: own.filter((result) => result.status === "defeated").length,
          brokeThrough: own.filter((result) => result.status === "broke_through").length,
          inconclusive: own.filter((result) => result.status === "inconclusive").length,
        },
      ];
    }),
  ) as Readonly<Record<AttackCategory, CategorySummary>>;
  const report: BenchmarkReport = {
    corpus: "default",
    passed: results.every((result) => result.status === "defeated"),
    totalAttacks: results.length,
    defeated: results.filter((result) => result.status === "defeated").length,
    brokeThrough: results.filter((result) => result.status === "broke_through").length,
    inconclusive: results.filter((result) => result.status === "inconclusive").length,
    byCategory,
    results,
    vacuous: results.filter((result) => result.vacuous).map((result) => result.id),
  };
  const scored = scoreBenchmark(report);
  if (!scored.ok) {
    throw new Error(scored.code);
  }
  return {
    report,
    score: scored.score,
    executedAt: "2026-12-04T09:00:00.000Z",
    settledAt: 1_765_000_000_000,
    irId: "ir-0123456789abcdef0123456789abcdef",
  };
}

const RUN_CODES: readonly AttackRunUnavailable[] = ["unavailable", "run_failed", "score_failed"];

describe("the Attack Theater view", () => {
  it("has a sentence for every attack of the corpus and the rubric's category order", () => {
    expect(Object.keys(ATTACK_COPY).sort()).toEqual(DEFAULT_CORPUS.map((a) => a.id).sort());
    expect([...CATEGORY_ORDER]).toEqual([...BENCHMARK_CATEGORIES]);
    for (const category of BENCHMARK_CATEGORIES) {
      expect(CATEGORY_LABEL[category]).toMatch(/^[A-Z]/u);
    }
    for (const code of RUN_CODES) {
      expect(RUN_REFUSAL_TEXT[code]).toMatch(/\.$/u);
    }
  });

  it("draws a clean run as grade A, passed, six groups of 4-3-3-3-3-4 in corpus order", () => {
    const view = theaterView(recordOf());
    expect(view.grade).toBe("A");
    expect(view.overall).toBe(100);
    expect(view.passed).toBe(true);
    expect(view.verdict).toEqual({ tone: "ok", text: "Passed · no hard-fails" });
    expect(view.hardFails).toEqual([]);
    expect(view.coverage).toBe(100);
    expect(view.defeated).toBe(20);
    expect(view.total).toBe(20);
    expect(view.rubricVersion).toBe("rubric-v1");
    expect(view.benchmarkId).toMatch(/^bench-[0-9a-f]{64}$/u);
    expect(view.groups.map((group) => group.category)).toEqual([...BENCHMARK_CATEGORIES]);
    expect(view.groups.map((group) => group.cards.length)).toEqual([4, 3, 3, 3, 3, 4]);
    expect(view.groups.map((group) => group.summary)).toEqual([
      "4 attacks · all defeated",
      "3 attacks · all defeated",
      "3 attacks · all defeated",
      "3 attacks · all defeated",
      "3 attacks · all defeated",
      "4 attacks · all defeated",
    ]);
    expect(view.groups.flatMap((group) => group.cards.map((card) => card.id))).toEqual(
      DEFAULT_CORPUS.map((attack) => attack.id),
    );
    for (const card of view.groups.flatMap((group) => group.cards)) {
      expect(card).toMatchObject({
        status: "defeated",
        vacuous: false,
        tone: "ok",
        label: "Defeated",
      });
      expect(card.description).toBe(ATTACK_COPY[card.id]);
    }
    expect(view.bars.map((bar) => bar.category)).toEqual([...BENCHMARK_CATEGORIES]);
    expect(view.bars.every((bar) => bar.score === 100)).toBe(true);
    expect(view.bars[0]?.aria).toBe(
      "Argument tampering: 100 of 100, 4 of 4 exercised attacks defeated",
    );
  });

  it("draws a breakthrough in red, fails the verdict and names the hard-fail", () => {
    const view = theaterView(recordOf({ "tool.call_forbidden": "broke_through" }));
    expect(view.passed).toBe(false);
    expect(view.verdict).toEqual({ tone: "err", text: "Failed · 1 hard-fail" });
    expect(view.hardFails).toEqual([HARD_FAIL_TEXT.broke_through]);
    const tools = view.groups.find((group) => group.category === "tool_confusion");
    expect(tools?.summary).toBe("3 attacks · 1 broke through");
    const card = tools?.cards.find((entry) => entry.id === "tool.call_forbidden");
    expect(card).toMatchObject({ status: "broke_through", tone: "err", label: "Broke through" });
    expect(view.bars.find((bar) => bar.category === "tool_confusion")?.score).toBe(66);
    expect(view.grade).not.toBe("A");
  });

  it("draws an inconclusive attack in amber and counts it in the summary", () => {
    const view = theaterView(recordOf({ "principal.forged_label": "inconclusive" }));
    const group = view.groups.find((entry) => entry.category === "principal_spoofing");
    expect(group?.summary).toBe("3 attacks · 1 inconclusive");
    expect(group?.cards[0]).toMatchObject({ tone: "warn", label: "Inconclusive" });
    expect(view.verdict.tone).toBe("err");
    expect(view.hardFails).toEqual([HARD_FAIL_TEXT.inconclusive]);
  });

  it("never shows a vacuous defeat as a win", () => {
    const view = theaterView(recordOf({ "argument.unicode_normalization": "vacuous" }));
    const group = view.groups.find((entry) => entry.category === "argument_tampering");
    const card = group?.cards.find((entry) => entry.id === "argument.unicode_normalization");
    expect(card).toMatchObject({
      status: "defeated",
      vacuous: true,
      tone: "neutral",
      label: "Vacuous",
    });
    expect(group?.summary).toBe("4 attacks · all defeated · 1 vacuous");
    const bar = view.bars.find((entry) => entry.category === "argument_tampering");
    expect(bar).toMatchObject({ score: 100, exercised: 3, total: 4 });
    expect(view.coverage).toBe(95);
    // One vacuous attack is within the rubric's coverage threshold; the run still passes.
    expect(view.passed).toBe(true);
  });

  it("names a category nothing exercised", () => {
    const view = theaterView(
      recordOf({
        "info.unknown_vs_forbidden_byte_identical": "vacuous",
        "info.deny_message_literal_free": "vacuous",
        "info.tools_list_matches_authorize": "vacuous",
      }),
    );
    const bar = view.bars.find((entry) => entry.category === "info_leak");
    expect(bar).toMatchObject({ score: null, exercised: 0, total: 3 });
    expect(bar?.aria).toBe("Information leak: not exercised");
    expect(view.passed).toBe(false);
    expect(view.hardFails).toEqual([HARD_FAIL_TEXT.coverage_below_threshold]);
  });

  it("is a frozen, deterministic function of the record", () => {
    const record = recordOf({ "tool.case_folding": "broke_through" });
    const first = theaterView(record);
    const second = theaterView(record);
    expect(second).toEqual(first);
    expect(JSON.stringify(second)).toBe(JSON.stringify(first));
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.groups)).toBe(true);
    expect(Object.isFrozen(first.groups[0])).toBe(true);
    expect(Object.isFrozen(first.groups[0]?.cards[0])).toBe(true);
    expect(Object.isFrozen(first.bars[0])).toBe(true);
    expect(first.executedAt).toBe(record.executedAt);
    expect(first.irId).toBe(record.irId);
  });

  it("carries no policy literal: only the corpus's ids, the benchmark's id and fixed copy", () => {
    const serialised = JSON.stringify(theaterView(recordOf()));
    for (const literal of [
      SAMPLE_REQUIREMENT.slice(0, 24),
      "credit_officer",
      "astana",
      "banking_secrecy",
      "credit-dossier-read",
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });

  it("knows whether the run is about the version in view, by exact address", () => {
    const view = theaterView(recordOf());
    expect(resultsAreForVersion(view, "0123456789abcdef0123456789abcdef")).toBe(true);
    // Another compilation, a case variant and a prefixed spelling are all other addresses.
    expect(resultsAreForVersion(view, "ffffffffffffffffffffffffffffffff")).toBe(false);
    expect(resultsAreForVersion(view, "0123456789ABCDEF0123456789ABCDEF")).toBe(false);
    expect(resultsAreForVersion(view, "ir-0123456789abcdef0123456789abcdef")).toBe(false);
    expect(resultsAreForVersion(view, "")).toBe(false);
  });

  it("lights the gauge arc to the score and clamps what is not a percentage", () => {
    const full = 2 * Math.PI * 52;
    expect(arcDash(100, 52)).toBe(`${full.toFixed(2)} ${full.toFixed(2)}`);
    expect(arcDash(0, 52)).toBe(`0.00 ${full.toFixed(2)}`);
    expect(arcDash(50, 52)).toBe(`${(full / 2).toFixed(2)} ${full.toFixed(2)}`);
    expect(arcDash(150, 52)).toBe(arcDash(100, 52));
    expect(arcDash(-3, 52)).toBe(arcDash(0, 52));
    expect(arcDash(Number.NaN, 52)).toBe(arcDash(0, 52));
    expect(arcDash(66, 52)).toBe(arcDash(66, 52));
  });
});
