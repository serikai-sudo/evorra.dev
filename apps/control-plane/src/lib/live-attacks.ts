import type { ValidationBundle } from "@mcpshield/policy-engine";
import {
  createSecurityGate,
  projectReport,
  scoreBenchmark,
  type BenchmarkReport,
  type BenchmarkScore,
  type SecurityGate,
  type SecurityReport,
} from "@mcpshield/security-gate";

import { sampleTarget } from "./compile";
import { VOCABULARY, type Vocabulary } from "./fixtures";
import { getLiveMcpServer, type LiveMcpServer } from "./mcp-server";
import { workspaceState } from "./workspace-context";

/**
 * The twenty-attack run the Attacks tab shows: the real security gate against the real composition
 * the endpoint is serving, scored with the real benchmark rubric.
 *
 * The run is the passport's run, step for step — `getLiveMcpServer()`, the live bundle,
 * `createSecurityGate().run(sampleTarget(bundle, VOCABULARY))` — so what this screen reports and what
 * the regulator's document records are the same corpus against the same target. Two things differ
 * from the passport, and both are the point of the screen:
 *
 *   - a run that did **not** pass is still a record. The passport refuses to sign a failed run
 *     because a passport asserts a proof; this tab exists to show what the attacks found, and a
 *     breakthrough is the one result an operator must see;
 *   - the report is scored (`scoreBenchmark`), because the design shows a grade, a verdict and a
 *     score per category, and the rubric that computes them is the gate's own `BENCHMARK_V1`.
 *
 * Nothing here runs on view. A run costs seconds of the deployment's CPU, so it starts when an
 * operator asks, one at a time: a second caller joins the run in flight, and the result is kept in
 * the process until the next run replaces it.
 */

export type AttackRunUnavailable =
  /** There is no live server to attack. */
  | "unavailable"
  /** The gate itself threw, which it promises never to do. */
  | "run_failed"
  /** The gate's own report could not be scored: a defect in the runner, never the target's fault. */
  | "score_failed";

export type AttackRunRecord = {
  /** The run as plain data: `projectReport(report)`, which drops the attacks' evidence text. */
  readonly report: BenchmarkReport;
  readonly score: BenchmarkScore;
  /** The gate's own clock, as ISO 8601. */
  readonly executedAt: string;
  /** `Date.now()` when the run settled. */
  readonly settledAt: number;
  /** `live.irId` at run time: the policy these results are about. */
  readonly irId: string;
};

export type AttackRunResult =
  | { readonly ok: true; readonly record: AttackRunRecord }
  | { readonly ok: false; readonly code: AttackRunUnavailable };

export type AttackRunDeps = {
  readonly live?: LiveMcpServer;
  readonly gate?: SecurityGate;
};

export type AttackRunState =
  | { readonly kind: "none" }
  | { readonly kind: "running" }
  | {
      readonly kind: "ran";
      readonly record: AttackRunRecord;
      /** A later run that refused. The results below are still the last completed run's. */
      readonly staleAttempt?: { readonly code: AttackRunUnavailable; readonly at: number };
    }
  | { readonly kind: "failed"; readonly code: AttackRunUnavailable; readonly settledAt: number };

type RunStore = {
  inFlight: Promise<AttackRunResult> | undefined;
  ran: AttackRunRecord | undefined;
  lastFailure: { readonly code: AttackRunUnavailable; readonly at: number } | undefined;
};

/**
 * The run this process holds. Process-wide, not module-wide: the action that starts a run and the
 * page that shows it are compiled into different webpack layers, each with its own copy of this
 * module, so a `let` here would be two variables (see `process-state.ts`).
 */
const getStore = () =>
  workspaceState<RunStore>("live-attacks", () => ({
    inFlight: undefined,
    ran: undefined,
    lastFailure: undefined,
  }));

/**
 * What this process has to show, free of charge: a store read, like `getLivePassportSnapshot()`.
 * The tab calls this and never the run.
 */
export function getLiveAttacksSnapshot(): AttackRunState {
  const { inFlight, ran, lastFailure } = getStore();
  if (ran !== undefined) {
    return {
      kind: "ran",
      record: ran,
      ...(lastFailure === undefined ? {} : { staleAttempt: lastFailure }),
    };
  }
  if (lastFailure !== undefined) {
    return { kind: "failed", code: lastFailure.code, settledAt: lastFailure.at };
  }
  return inFlight === undefined ? { kind: "none" } : { kind: "running" };
}

/** Forgets what this process ran. Only a test needs it; nothing in a deployment calls it. */
export function resetLiveAttacks(): void {
  const store = getStore();
  store.inFlight = undefined;
  store.ran = undefined;
  store.lastFailure = undefined;
}

/**
 * Runs the corpus against the live composition, or hands back the run this process already has.
 *
 * Never rejects: every refusal is a fixed code, and no value of a variable, no policy literal and
 * no attack evidence reaches it. `force` asks for a fresh run; without it a caller gets the one
 * that exists. A caller with no run in hand always runs, so a refusal is retried rather than
 * remembered as the answer.
 */
/** A policy to attack: the Cedar bundle, the tools it is written against, and its IR address. */
export type AttackCorpusInput = {
  readonly bundle: ValidationBundle;
  readonly vocabulary: Vocabulary;
  readonly irId: string;
};

export type AttackCorpusResult =
  | {
      readonly ok: true;
      /**
       * The gate's own report, kept because the Evidence Passport's `projectAttacks` needs the
       * live object (it reads `executedAt` as a `Date`), while the screen needs the projection.
       * One run answers both.
       */
      readonly report: SecurityReport;
      readonly record: AttackRunRecord;
    }
  | { readonly ok: false; readonly code: "score_failed" };

/**
 * The corpus against any compiled policy: the live composition's, or one a sandbox just compiled.
 *
 * Pure in the sense that matters here — it reads no singleton and keeps nothing. A gate that throws
 * (which it promises not to) propagates to the caller that owns the retry.
 */
export async function attackCorpus(
  input: AttackCorpusInput,
  gate: SecurityGate = createSecurityGate(),
): Promise<AttackCorpusResult> {
  const report = await gate.run(sampleTarget(input.bundle, input.vocabulary));
  const projected = projectReport(report);
  const scored = scoreBenchmark(projected);
  if (!scored.ok) {
    return { ok: false, code: "score_failed" };
  }
  return {
    ok: true,
    report,
    record: Object.freeze({
      report: projected,
      score: scored.score,
      executedAt: report.executedAt.toISOString(),
      settledAt: Date.now(),
      irId: input.irId,
    }),
  };
}

export async function runLiveAttacks(
  deps: AttackRunDeps = {},
  options: { readonly force?: boolean } = {},
): Promise<AttackRunResult> {
  const store = getStore();
  if (options.force !== true && store.ran !== undefined) {
    return { ok: true, record: store.ran };
  }
  if (store.inFlight !== undefined) {
    return store.inFlight;
  }
  const started = startRun(deps);
  store.inFlight = started;
  try {
    return await started;
  } finally {
    store.inFlight = undefined;
  }
}

async function startRun(deps: AttackRunDeps): Promise<AttackRunResult> {
  const store = getStore();
  try {
    const result = await run(deps);
    if (!result.ok) {
      store.lastFailure = { code: result.code, at: Date.now() };
      return result;
    }
    store.ran = result.record;
    // A fresh run supersedes an earlier refusal; there is nothing stale to report any more.
    store.lastFailure = undefined;
    return result;
  } catch {
    store.lastFailure = { code: "run_failed", at: Date.now() };
    return { ok: false, code: "run_failed" };
  }
}

async function run(deps: AttackRunDeps): Promise<AttackRunResult> {
  let live = deps.live;
  if (live === undefined) {
    const result = await getLiveMcpServer();
    if (!result.ok) {
      return { ok: false, code: "unavailable" };
    }
    live = result.live;
  }
  // The real corpus against the real composition — the same call the passport's producer makes.
  const corpus = await attackCorpus(
    { bundle: live.evidence.bundle, vocabulary: VOCABULARY, irId: live.irId },
    deps.gate,
  );
  return corpus.ok ? { ok: true, record: corpus.record } : { ok: false, code: corpus.code };
}
