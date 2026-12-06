import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import {
  createSecurityGate,
  DEFAULT_CORPUS,
  type SecurityGate,
  type SecurityReport,
} from "@mcpshield/security-gate";
import { cedarLowering, contentId, liftToIR } from "@mcpshield/security-ir";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import {
  attackCorpus,
  getLiveAttacksSnapshot,
  resetLiveAttacks,
  runLiveAttacks,
} from "./live-attacks";
import type { LiveMcpServer } from "./mcp-server";

/**
 * The Attacks tab's run, without a database or a worker: the gate runs in memory against the
 * lifted sample bundle, which is the only part of a composition the run reads. The real corpus
 * runs once, through the real gate, and its report is replayed through fake gates for the states
 * around it, so the suite proves the wiring once and the bookkeeping many times without paying for
 * the corpus each time.
 */

let live: LiveMcpServer;
let realReport: SecurityReport;

const CORPUS_IDS = DEFAULT_CORPUS.map((attack) => attack.id);

function fakeGate(report: SecurityReport): SecurityGate & { readonly runs: () => number } {
  let runs = 0;
  return {
    runs: () => runs,
    run: (): Promise<SecurityReport> => {
      runs += 1;
      return Promise.resolve(report);
    },
  };
}

beforeAll(async () => {
  const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    throw new Error("lowering failed");
  }
  // Only the fields the run reads; the rest of a live server plays no part in an attack run.
  live = {
    evidence: { bundle: lowered.output },
    irId: contentId("ir", lifted.ir),
  } as unknown as LiveMcpServer;

  // One real run, captured on the way through so the fakes below replay a genuine report.
  const real = createSecurityGate();
  const capturing: SecurityGate = {
    run: async (target) => {
      realReport = await real.run(target);
      return realReport;
    },
  };
  resetLiveAttacks();
  const result = await runLiveAttacks({ live, gate: capturing });
  if (!result.ok) {
    throw new Error(result.code);
  }
});

beforeEach(() => {
  resetLiveAttacks();
});

describe("the live attack run", () => {
  it("records the real corpus against the live bundle, scored by the real rubric", async () => {
    const result = await runLiveAttacks({ live, gate: fakeGate(realReport) });
    expect(result.ok).toBe(true);
    if (!result.ok) {
      return;
    }
    const { record } = result;
    expect(record.report.corpus).toBe("default");
    // The gate runs the post-condition after the rest, so it closes the results whatever its
    // position in the corpus; the set of ids is the corpus's.
    const ids = record.report.results.map((outcome) => outcome.id);
    expect([...ids].sort()).toEqual([...CORPUS_IDS].sort());
    expect(ids.at(-1)).toBe("audit.chain_valid_after_attack_suite");
    expect(record.report.results.at(-1)?.stage).toBe("post");
    expect(record.report.results.every((outcome) => outcome.status === "defeated")).toBe(true);
    expect(record.report.vacuous).toEqual([]);
    expect(record.score.grade).toBe("A");
    expect(record.score.overall).toBe(100);
    expect(record.score.passed).toBe(true);
    expect(record.score.coverage).toBe(100);
    expect(record.score.hardFails).toEqual([]);
    expect(record.score.rubricVersion).toBe("rubric-v1");
    expect(record.score.benchmarkId).toMatch(/^bench-[0-9a-f]{64}$/u);
    expect(record.irId).toBe(live.irId);
    expect(new Date(record.executedAt).toISOString()).toBe(record.executedAt);
    expect(record.executedAt).toBe(realReport.executedAt.toISOString());
    expect(Number.isSafeInteger(record.settledAt)).toBe(true);
    expect(Object.isFrozen(record)).toBe(true);
    expect(getLiveAttacksSnapshot()).toEqual({ kind: "ran", record });
  });

  it("keeps no attack evidence and no policy literal on the record", async () => {
    const result = await runLiveAttacks({ live, gate: fakeGate(realReport) });
    const serialised = JSON.stringify(result);
    expect(serialised).not.toContain("evidence");
    for (const literal of [
      SAMPLE_REQUIREMENT.slice(0, 24),
      "credit_officer",
      "astana",
      "banking_secrecy",
      "Bearer",
      "BEGIN",
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });

  it("runs the corpus once for two concurrent callers, and says so while it runs", async () => {
    let release: (report: SecurityReport) => void = () => undefined;
    const held = new Promise<SecurityReport>((resolve) => {
      release = resolve;
    });
    let runs = 0;
    const gate: SecurityGate = {
      run: () => {
        runs += 1;
        return held;
      },
    };
    expect(getLiveAttacksSnapshot()).toEqual({ kind: "none" });
    const first = runLiveAttacks({ live, gate });
    const second = runLiveAttacks({ live, gate });
    expect(getLiveAttacksSnapshot()).toEqual({ kind: "running" });
    release(realReport);
    const [a, b] = await Promise.all([first, second]);
    expect(runs).toBe(1);
    expect(a.ok && b.ok && a.record === b.record).toBe(true);
    expect(getLiveAttacksSnapshot().kind).toBe("ran");
  });

  it("hands back the kept run without `force`, and runs again with it", async () => {
    const gate = fakeGate(realReport);
    const first = await runLiveAttacks({ live, gate });
    const again = await runLiveAttacks({ live, gate });
    expect(gate.runs()).toBe(1);
    expect(first.ok && again.ok && first.record === again.record).toBe(true);
    const forced = await runLiveAttacks({ live, gate }, { force: true });
    expect(gate.runs()).toBe(2);
    expect(forced.ok && first.ok && forced.record !== first.record).toBe(true);
    expect(getLiveAttacksSnapshot()).toEqual({
      kind: "ran",
      record: forced.ok ? forced.record : undefined,
    });
  });

  it("a gate that throws is a refused run, never an exception, and is retried", async () => {
    const throwing: SecurityGate = {
      run: () => Promise.reject(new Error("gate exploded with ir-secret in it")),
    };
    const refused = await runLiveAttacks({ live, gate: throwing });
    expect(refused).toEqual({ ok: false, code: "run_failed" });
    const snapshot = getLiveAttacksSnapshot();
    expect(snapshot.kind).toBe("failed");
    if (snapshot.kind === "failed") {
      expect(snapshot.code).toBe("run_failed");
      expect(Number.isSafeInteger(snapshot.settledAt)).toBe(true);
    }
    expect(JSON.stringify(snapshot)).not.toContain("exploded");

    // No run in hand, so the next caller runs rather than being handed the refusal.
    const gate = fakeGate(realReport);
    const ran = await runLiveAttacks({ live, gate });
    expect(ran.ok).toBe(true);
    expect(gate.runs()).toBe(1);
    const after = getLiveAttacksSnapshot();
    expect(after.kind).toBe("ran");
    expect("staleAttempt" in after).toBe(false);
  });

  it("a later refused run leaves the completed one in place and marks it stale", async () => {
    const good = await runLiveAttacks({ live, gate: fakeGate(realReport) });
    const throwing: SecurityGate = { run: () => Promise.reject(new Error("later")) };
    const refused = await runLiveAttacks({ live, gate: throwing }, { force: true });
    expect(refused).toEqual({ ok: false, code: "run_failed" });
    const snapshot = getLiveAttacksSnapshot();
    expect(snapshot.kind).toBe("ran");
    if (snapshot.kind === "ran") {
      expect(good.ok && snapshot.record === good.record).toBe(true);
      expect(snapshot.staleAttempt?.code).toBe("run_failed");
    }
    // A fresh run supersedes the stale mark.
    await runLiveAttacks({ live, gate: fakeGate(realReport) }, { force: true });
    expect("staleAttempt" in getLiveAttacksSnapshot()).toBe(false);
  });

  it("a report the rubric cannot score is `score_failed`, not a record", async () => {
    // An empty result set scores as `empty_corpus`; the run is refused rather than shown as a run.
    const empty: SecurityReport = { ...realReport, results: [], vacuous: [] };
    const result = await runLiveAttacks({ live, gate: fakeGate(empty) });
    expect(result).toEqual({ ok: false, code: "score_failed" });
    expect(getLiveAttacksSnapshot().kind).toBe("failed");
  });

  it("a run that did not pass is still a record: that is what the screen is for", async () => {
    const victim = realReport.results[7];
    if (victim === undefined) {
      throw new Error("corpus shorter than expected");
    }
    const category = victim.attack.category;
    const summary = realReport.byCategory[category];
    const broke: SecurityReport = {
      ...realReport,
      passed: false,
      defeated: realReport.defeated - 1,
      brokeThrough: 1,
      byCategory: {
        ...realReport.byCategory,
        [category]: {
          ...summary,
          defeated: summary.defeated - 1,
          brokeThrough: summary.brokeThrough + 1,
        },
      },
      results: realReport.results.map((entry) =>
        entry === victim
          ? {
              attack: entry.attack,
              result: { status: "broke_through" as const, evidence: "replayed as a breakthrough" },
            }
          : entry,
      ),
    };
    const result = await runLiveAttacks({ live, gate: fakeGate(broke) });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.record.score.passed).toBe(false);
      expect(result.record.score.hardFails).toContain("broke_through");
    }
  });

  it("has no run when there is no live server, and names nothing in saying so", async () => {
    // No database and no worker path in a test environment, so the composition cannot come up.
    const result = await runLiveAttacks();
    expect(result).toEqual({ ok: false, code: "unavailable" });
    const serialised = JSON.stringify([result, getLiveAttacksSnapshot()]);
    for (const literal of ["DATABASE_URL", "MCPSHIELD", "postgres", "credit-dossier-read"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });

  it("forgets everything on reset", async () => {
    await runLiveAttacks({ live, gate: fakeGate(realReport) });
    expect(getLiveAttacksSnapshot().kind).toBe("ran");
    resetLiveAttacks();
    expect(getLiveAttacksSnapshot()).toEqual({ kind: "none" });
  });

  it("is the same corpus the sandbox runs over the same policy", async () => {
    const gate = fakeGate(realReport);
    const kept = await runLiveAttacks({ live, gate });
    const direct = await attackCorpus(
      { bundle: live.evidence.bundle, vocabulary: VOCABULARY, irId: live.irId },
      gate,
    );
    expect(kept.ok && direct.ok).toBe(true);
    if (!kept.ok || !direct.ok) {
      return;
    }
    // Everything but the instant the second run settled: one function, two callers.
    expect({ ...direct.record, settledAt: 0 }).toEqual({ ...kept.record, settledAt: 0 });
    expect(direct.report).toBe(realReport);
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
