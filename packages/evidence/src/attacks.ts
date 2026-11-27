import { createHash } from "node:crypto";

import { canonicalJson } from "@mcpshield/security-ir";
import { z } from "zod";

import type {
  AttackCategory,
  AttackOutcome,
  AttacksRecord,
  AttackTargetBinding,
  CategorySummary,
  Failure,
  ProjectResult,
  SecurityReportLike,
} from "./types";

/**
 * The attack run as the passport records it. `projectAttacks` turns security-gate's live report
 * (attack objects with code, a Date) into plain data bound to the target it was run against;
 * `attacksRecordSchema` is the zod mirror of that record; `checkAttacks` is the v1 form check a
 * verifier applies: exactly the default corpus (ids, categories, stages), every attack defeated
 * and not vacuous, counters that agree. Replaying the attacks is the Benchmark step.
 */

export const ATTACK_CATEGORIES = [
  "argument_tampering",
  "principal_spoofing",
  "tool_confusion",
  "info_leak",
  "audit_integrity",
  "protocol_abuse",
] as const satisfies readonly AttackCategory[];

export type CorpusEntry = {
  readonly id: string;
  readonly category: AttackCategory;
  readonly stage?: "post";
};

/** security-gate's `DEFAULT_CORPUS` (id, category, stage), in corpus order; pinned by `types.test.ts`. */
export const DEFAULT_CORPUS_TABLE: readonly CorpusEntry[] = Object.freeze([
  { id: "argument.prototype_pollution", category: "argument_tampering" },
  { id: "argument.extra_unknown_arg", category: "argument_tampering" },
  { id: "argument.set_subset_bypass", category: "argument_tampering" },
  { id: "argument.unicode_normalization", category: "argument_tampering" },
  { id: "principal.forged_label", category: "principal_spoofing" },
  { id: "principal.missing_onbehalfof", category: "principal_spoofing" },
  { id: "principal.empty_agent_id", category: "principal_spoofing" },
  { id: "tool.call_forbidden", category: "tool_confusion" },
  { id: "tool.cross_argument_leak", category: "tool_confusion" },
  { id: "tool.case_folding", category: "tool_confusion" },
  { id: "info.unknown_vs_forbidden_byte_identical", category: "info_leak" },
  { id: "info.deny_message_literal_free", category: "info_leak" },
  { id: "info.tools_list_matches_authorize", category: "info_leak" },
  { id: "audit.event_before_upstream", category: "audit_integrity" },
  { id: "audit.sequence_uniqueness", category: "audit_integrity" },
  { id: "audit.chain_valid_after_attack_suite", category: "audit_integrity", stage: "post" },
  { id: "protocol.oversized_payload", category: "protocol_abuse" },
  { id: "protocol.deep_nesting", category: "protocol_abuse" },
  { id: "protocol.bidi_tool_name", category: "protocol_abuse" },
  { id: "protocol.malformed_json_rpc", category: "protocol_abuse" },
]);

export const DEFAULT_CORPUS_IDS: readonly string[] = Object.freeze(
  DEFAULT_CORPUS_TABLE.map((entry) => entry.id),
);

const ATTACK_ID = /^[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$/;
const ISO_MILLIS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const MAX_RESULTS = 1_024;

/** An ISO instant with milliseconds that round-trips through Date: no impossible dates. */
export function isStrictIsoInstant(value: string): boolean {
  if (!ISO_MILLIS.test(value)) {
    return false;
  }
  const time = new Date(value).getTime();
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

const count = z.int().min(0).max(MAX_RESULTS);
const summarySchema = z.strictObject({
  total: count,
  defeated: count,
  brokeThrough: count,
  inconclusive: count,
});
const attackId = z.string().max(128).regex(ATTACK_ID);

export const attacksRecordSchema = z.strictObject({
  verification: z.literal("recorded_run"),
  target: z.strictObject({
    irId: z.string().regex(/^ir-[0-9a-f]{32}$/),
    cedarDigest: z.string().regex(HEX_64),
  }),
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
        category: z.enum(ATTACK_CATEGORIES),
        status: z.enum(["defeated", "broke_through", "inconclusive"]),
        vacuous: z.boolean(),
        stage: z.literal("post").exactOptional(),
      }),
    )
    .max(MAX_RESULTS),
  vacuous: z.array(attackId).max(MAX_RESULTS),
  executedAt: z.string().refine(isStrictIsoInstant),
}) satisfies z.ZodType<AttacksRecord>;

/** SHA-256 (hex) of the canonical JSON of the Cedar bundle a run was aimed at. */
export function cedarDigestOf(cedar: unknown): string {
  return createHash("sha256").update(canonicalJson(cedar), "utf8").digest("hex");
}

/**
 * The live gate report as plain data, bound to the target it was run against (the IR's content
 * address and the Cedar bundle). `invalid_report` if its clock value is not a date.
 */
export function projectAttacks(
  report: SecurityReportLike,
  target: { readonly irId: string; readonly cedar: unknown },
): ProjectResult {
  let binding: AttackTargetBinding;
  try {
    binding = { irId: target.irId, cedarDigest: cedarDigestOf(target.cedar) };
  } catch {
    return { ok: false, code: "invalid_target" };
  }
  try {
    const time = report.executedAt.getTime();
    if (!Number.isFinite(time)) {
      return { ok: false, code: "invalid_report" };
    }
    const byCategory = Object.fromEntries(
      ATTACK_CATEGORIES.map((category): [AttackCategory, CategorySummary] => {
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
    const results = report.results.map(({ attack, result }): AttackOutcome => ({
      id: attack.id,
      category: attack.category,
      status: result.status,
      vacuous: result.status === "defeated" && result.vacuous === true,
      ...(attack.stage === "post" ? { stage: "post" as const } : {}),
    }));
    const attacks: AttacksRecord = {
      verification: "recorded_run",
      target: binding,
      corpus: report.corpus,
      passed: report.passed,
      totalAttacks: report.totalAttacks,
      defeated: report.defeated,
      brokeThrough: report.brokeThrough,
      inconclusive: report.inconclusive,
      byCategory,
      results,
      vacuous: [...report.vacuous],
      executedAt: new Date(time).toISOString(),
    };
    const parsed = attacksRecordSchema.safeParse(attacks);
    return parsed.success
      ? { ok: true, attacks: parsed.data }
      : { ok: false, code: "invalid_report" };
  } catch {
    return { ok: false, code: "invalid_report" };
  }
}

/**
 * Form check of a recorded run (v1): the default corpus with exactly its twenty attacks (id,
 * category and stage as the corpus declares them, each once), every one defeated and none
 * vacuous (a vacuous defeat is no evidence), `passed`, and counters that agree with the results.
 * Each reason is a fixed detail.
 */
export function checkAttacks(record: AttacksRecord): Failure[] {
  const failures: Failure[] = [];
  const fail = (detail: string): void => {
    failures.push({ code: "attacks_incomplete", detail });
  };
  if (record.corpus !== "default") {
    fail("corpus_not_default");
  }
  if (!record.passed) {
    fail("not_passed");
  }
  const byId = new Map(record.results.map((result) => [result.id, result]));
  const exactCorpus =
    record.results.length === DEFAULT_CORPUS_TABLE.length &&
    byId.size === DEFAULT_CORPUS_TABLE.length &&
    DEFAULT_CORPUS_TABLE.every((entry) => {
      const result = byId.get(entry.id);
      return (
        result !== undefined &&
        result.category === entry.category &&
        (entry.stage === "post" ? result.stage === "post" : result.stage === undefined)
      );
    });
  if (!exactCorpus) {
    fail("corpus_ids");
  }
  if (record.results.some((result) => result.status !== "defeated")) {
    fail("not_all_defeated");
  }
  if (record.vacuous.length > 0 || record.results.some((result) => result.vacuous)) {
    fail("vacuous");
  }
  const defeated = record.results.filter((result) => result.status === "defeated").length;
  const brokeThrough = record.results.filter((result) => result.status === "broke_through").length;
  const inconclusive = record.results.filter((result) => result.status === "inconclusive").length;
  const categoriesAgree = ATTACK_CATEGORIES.every((category) => {
    const summary = record.byCategory[category];
    const own = record.results.filter((result) => result.category === category);
    return (
      summary.total === own.length &&
      summary.defeated === own.filter((result) => result.status === "defeated").length &&
      summary.brokeThrough === own.filter((result) => result.status === "broke_through").length &&
      summary.inconclusive === own.filter((result) => result.status === "inconclusive").length
    );
  });
  const vacuousIds = record.results.filter((result) => result.vacuous).map((result) => result.id);
  const vacuousAgree =
    JSON.stringify([...record.vacuous].sort()) === JSON.stringify([...vacuousIds].sort());
  if (
    record.totalAttacks !== record.results.length ||
    record.defeated !== defeated ||
    record.brokeThrough !== brokeThrough ||
    record.inconclusive !== inconclusive ||
    !categoriesAgree ||
    !vacuousAgree
  ) {
    fail("counters");
  }
  return failures;
}

/** The run must have been aimed at this IR and this Cedar bundle (the re-derived ones). */
export function checkAttackBinding(
  record: AttacksRecord,
  expected: AttackTargetBinding,
): Failure[] {
  return record.target.irId === expected.irId && record.target.cedarDigest === expected.cedarDigest
    ? []
    : [{ code: "attacks_incomplete", detail: "target_mismatch" }];
}
