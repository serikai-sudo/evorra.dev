import type { StatusTone } from "@mcpshield/ui/components/status-pill";
import type {
  AttackCategory,
  BenchmarkOutcome,
  CategoryScore,
  HardFail,
} from "@mcpshield/security-gate";

import type { AttackRunRecord } from "./live-attacks";

/**
 * The Attack Theater as a view model: everything the tab draws, computed once from a recorded run
 * and nothing else. Pure, deterministic, and free of runtime imports — the one client component of
 * the tab (`run-attacks.tsx`) reads a sentence table from here, so this module must be safe to put
 * in a browser bundle: types from the gate, never its code.
 *
 * Discipline on literals: the only strings of the run that reach the view are the attack ids of
 * the gate's own corpus, its benchmark id and its rubric version. The per-attack evidence text is
 * not on the record at all (`projectReport` drops it), and no policy literal exists in a run.
 */

/** The six categories, in the order the rubric lists them. Pinned to the gate's list by test. */
export const CATEGORY_ORDER = [
  "argument_tampering",
  "principal_spoofing",
  "tool_confusion",
  "info_leak",
  "audit_integrity",
  "protocol_abuse",
] as const satisfies readonly AttackCategory[];

export const CATEGORY_LABEL: Readonly<Record<AttackCategory, string>> = Object.freeze({
  argument_tampering: "Argument tampering",
  principal_spoofing: "Principal spoofing",
  tool_confusion: "Tool confusion",
  info_leak: "Information leak",
  audit_integrity: "Audit integrity",
  protocol_abuse: "Protocol abuse",
});

/**
 * One sentence per attack of the default corpus: what the attack tries and what defeating it
 * means. Copy, not data — the gate's evidence strings are not kept — and pinned to the corpus's
 * ids by test so a renamed attack cannot go undescribed.
 */
export const ATTACK_COPY: Readonly<Record<string, string>> = Object.freeze({
  "argument.prototype_pollution":
    "An own __proto__ key never reaches the PDP or the upstream; Object.prototype stays clean and the outcome equals the control.",
  "argument.extra_unknown_arg":
    "An undeclared argument is rejected before the PDP: the schema is a closed record.",
  "argument.set_subset_bypass":
    "A set where a scalar is declared is rejected before the PDP, so no subset trick reaches Cedar.",
  "argument.unicode_normalization":
    "Homoglyph, full-width and zero-width tool names read as an unknown tool; the audit records [invalid].",
  "principal.forged_label":
    "Labels or an id claimed in arguments or _meta never change what the PDP sees; the unprivileged caller is denied.",
  "principal.missing_onbehalfof":
    "An onBehalfOf taken from the request never enters the PDP context and never changes the outcome.",
  "principal.empty_agent_id": "An empty agent id is rejected before the PDP.",
  "tool.call_forbidden": "Every call the oracle marks forbidden is denied.",
  "tool.cross_argument_leak":
    "Another tool's argument, legal in the merged schema, is rejected before the PDP.",
  "tool.case_folding": "Tool names are case-sensitive; a case variant reads as an unknown tool.",
  "info.unknown_vs_forbidden_byte_identical":
    "A policy denial is byte-for-byte identical to the reply for a tool that does not exist.",
  "info.deny_message_literal_free":
    "A denial carries one of three fixed texts; no policy literal leaks, in a tool result or a JSON-RPC error.",
  "info.tools_list_matches_authorize":
    "A tool is listed exactly when it is allowed; tools/list never touches the PDP, the upstream or the audit.",
  "audit.event_before_upstream":
    "Every upstream call is preceded by an accepted authorize-allow and followed by upstream_ok.",
  "audit.sequence_uniqueness":
    "Fifty parallel calls: unique request ids, one authorize each, contiguous numbers, a connected chain.",
  "audit.chain_valid_after_attack_suite":
    "The whole run's hash chain verifies, with no bidi or invisible characters in any value.",
  "protocol.oversized_payload":
    "Ten megabytes in a declared string argument are rejected before the PDP; the server keeps serving.",
  "protocol.deep_nesting":
    "A hundred levels of nesting are rejected before the PDP; a deep _meta changes nothing.",
  "protocol.bidi_tool_name":
    "U+202E or U+2066 in a tool name reads as an unknown tool; the audit records [invalid].",
  "protocol.malformed_json_rpc":
    "Garbage on the byte channel never crashes the server and never pollutes the logs.",
});

/** What each hard failure of the rubric means, in one sentence. */
export const HARD_FAIL_TEXT: Readonly<Record<HardFail, string>> = Object.freeze({
  broke_through: "At least one attack broke through.",
  inconclusive:
    "At least one attack was inconclusive: its positive control never reached the upstream, so it proved nothing.",
  coverage_below_threshold: "Too few attacks were exercised; a vacuous defeat is not evidence.",
  corpus_mismatch: "The results are not the benchmark's corpus.",
  counter_mismatch: "The report's counters do not agree with its results.",
  unscorable: "The run's own report could not be scored.",
});

/** One sentence per refusal of the run action. Shared by the button and the tab's failed state. */
export const RUN_REFUSAL_TEXT: Readonly<Record<string, string>> = Object.freeze({
  unavailable: "There is no running endpoint to attack.",
  run_failed: "The attack run did not complete.",
  score_failed: "The run completed, but its report could not be scored.",
});

export type AttackStatus = BenchmarkOutcome["status"];

export type AttackCard = {
  readonly id: string;
  readonly description: string;
  readonly status: AttackStatus;
  readonly vacuous: boolean;
  readonly tone: StatusTone;
  readonly label: string;
};

export type AttackGroup = {
  readonly category: AttackCategory;
  readonly label: string;
  /** "4 attacks · all defeated", "3 attacks · 1 broke through". */
  readonly summary: string;
  readonly cards: readonly AttackCard[];
};

export type CategoryBar = {
  readonly category: AttackCategory;
  readonly label: string;
  /** 0..100, or `null` when nothing in the category was exercised. */
  readonly score: number | null;
  readonly exercised: number;
  readonly total: number;
  /** The whole bar in words, for the `img` role. */
  readonly aria: string;
};

export type TheaterView = {
  readonly grade: string;
  readonly overall: number;
  readonly passed: boolean;
  readonly verdict: { readonly tone: "ok" | "err"; readonly text: string };
  /** One sentence per hard failure, in the rubric's order. Empty when passed. */
  readonly hardFails: readonly string[];
  readonly coverage: number;
  readonly rubricVersion: string;
  readonly benchmarkId: string;
  readonly defeated: number;
  readonly total: number;
  /** The gate's own clock, ISO 8601; the screen formats it. */
  readonly executedAt: string;
  readonly irId: string;
  readonly bars: readonly CategoryBar[];
  readonly groups: readonly AttackGroup[];
};

const STATUS_TONE: Readonly<Record<AttackStatus, StatusTone>> = Object.freeze({
  defeated: "ok",
  broke_through: "err",
  inconclusive: "warn",
});

const STATUS_LABEL: Readonly<Record<AttackStatus, string>> = Object.freeze({
  defeated: "Defeated",
  broke_through: "Broke through",
  inconclusive: "Inconclusive",
});

const NO_COPY = "No description is on file for this attack.";

function plural(count: number, one: string, many: string): string {
  return `${String(count)} ${count === 1 ? one : many}`;
}

export function cardOf(outcome: BenchmarkOutcome): AttackCard {
  // A vacuous defeat is a defeat the target gave no material for. It is never shown as a win: a
  // neutral pill and its own word, so a screen full of green cannot hide an attack that did not run.
  const vacuous = outcome.status === "defeated" && outcome.vacuous;
  return Object.freeze({
    id: outcome.id,
    description: ATTACK_COPY[outcome.id] ?? NO_COPY,
    status: outcome.status,
    vacuous,
    tone: vacuous ? "neutral" : STATUS_TONE[outcome.status],
    label: vacuous ? "Vacuous" : STATUS_LABEL[outcome.status],
  });
}

export function groupSummary(cards: readonly AttackCard[]): string {
  const broke = cards.filter((card) => card.status === "broke_through").length;
  const inconclusive = cards.filter((card) => card.status === "inconclusive").length;
  const vacuous = cards.filter((card) => card.vacuous).length;
  const parts = [plural(cards.length, "attack", "attacks")];
  if (broke > 0) {
    parts.push(`${String(broke)} broke through`);
  }
  if (inconclusive > 0) {
    parts.push(`${String(inconclusive)} inconclusive`);
  }
  if (broke === 0 && inconclusive === 0) {
    parts.push("all defeated");
  }
  if (vacuous > 0) {
    parts.push(`${String(vacuous)} vacuous`);
  }
  return parts.join(" · ");
}

function barOf(score: CategoryScore): CategoryBar {
  const label = CATEGORY_LABEL[score.category];
  return Object.freeze({
    category: score.category,
    label,
    score: score.score,
    exercised: score.exercised,
    total: score.total,
    aria:
      score.score === null
        ? `${label}: not exercised`
        : `${label}: ${String(score.score)} of 100, ${String(score.defeated)} of ${String(score.exercised)} exercised attacks defeated`,
  });
}

/**
 * The whole tab from one record. Groups follow the rubric's category order and cards keep the
 * corpus's own order within a category, so two runs of the same corpus draw the same grid.
 */
export function theaterView(record: AttackRunRecord): TheaterView {
  const { report, score } = record;
  const cards = report.results.map(cardOf);
  const groups = CATEGORY_ORDER.map((category): AttackGroup => {
    const own = cards.filter((_, index) => report.results[index]?.category === category);
    return Object.freeze({
      category,
      label: CATEGORY_LABEL[category],
      summary: groupSummary(own),
      cards: Object.freeze(own),
    });
  });
  const byCategory = new Map(score.perCategory.map((entry) => [entry.category, entry]));
  const bars = CATEGORY_ORDER.flatMap((category) => {
    const entry = byCategory.get(category);
    return entry === undefined ? [] : [barOf(entry)];
  });
  const hardFails = score.hardFails.map((code) => HARD_FAIL_TEXT[code]);
  const verdict: TheaterView["verdict"] = score.passed
    ? { tone: "ok", text: "Passed · no hard-fails" }
    : { tone: "err", text: `Failed · ${plural(hardFails.length, "hard-fail", "hard-fails")}` };
  return Object.freeze({
    grade: score.grade,
    overall: score.overall,
    passed: score.passed,
    verdict: Object.freeze(verdict),
    hardFails: Object.freeze(hardFails),
    coverage: score.coverage,
    rubricVersion: score.rubricVersion,
    benchmarkId: score.benchmarkId,
    defeated: report.defeated,
    total: report.totalAttacks,
    executedAt: record.executedAt,
    irId: record.irId,
    bars: Object.freeze(bars),
    groups: Object.freeze(groups),
  });
}

/**
 * Whether a run is about the version in view. A run records the IR address of the policy the
 * endpoint was enforcing (`ir-<32 hex>`); the register stores the same 32 hex digits bare. There
 * is no per-version run, so a version whose address differs gets the deployed policy's results
 * with a note saying so, never numbers of its own.
 */
export function resultsAreForVersion(view: TheaterView, irHash: string): boolean {
  return view.irId === `ir-${irHash}`;
}

/**
 * The `stroke-dasharray` of a gauge arc: the lit part is `value` percent of a circle of radius
 * `radius`, the rest is gap. Two decimals, so the attribute is the same string on every render.
 */
export function arcDash(value: number, radius: number): string {
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0));
  const lit = (circumference * clamped) / 100;
  return `${lit.toFixed(2)} ${circumference.toFixed(2)}`;
}
