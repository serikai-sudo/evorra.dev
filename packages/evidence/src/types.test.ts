import type {
  AttackCategory as GateAttackCategory,
  AttackResult,
  SecurityReport,
} from "@mcpshield/security-gate";
import { DEFAULT_CORPUS } from "@mcpshield/security-gate";
import { describe, expect, it } from "vitest";

import { ATTACK_CATEGORIES, DEFAULT_CORPUS_IDS, DEFAULT_CORPUS_TABLE } from "./attacks";
import type { AttackCategory, AttackStatus, SecurityReportLike } from "./types";

/** Mutual assignability: neither side has a member the other lacks. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const categoriesAreIdentical: Same<AttackCategory, GateAttackCategory> = true;
const statusesAreIdentical: Same<AttackStatus, AttackResult["status"]> = true;

/** The gate's live report fits the projection's input without a runtime dependency. */
function accepts(report: SecurityReport): SecurityReportLike {
  return report;
}

describe("contract with @mcpshield/security-gate (type-only)", () => {
  it("attack categories and statuses are identical types, and SecurityReport fits the projection", () => {
    expect([categoriesAreIdentical, statusesAreIdentical]).toEqual([true, true]);
    expect(typeof accepts).toBe("function");
    expect(ATTACK_CATEGORIES).toHaveLength(6);
  });

  it("mirrors the ids, categories and stages of the default corpus", () => {
    expect(DEFAULT_CORPUS.map((attack) => attack.id)).toEqual([...DEFAULT_CORPUS_IDS]);
    expect(
      DEFAULT_CORPUS.map((attack) => ({
        id: attack.id,
        category: attack.category,
        ...(attack.stage === "post" ? { stage: "post" as const } : {}),
      })),
    ).toEqual([...DEFAULT_CORPUS_TABLE]);
    expect(new Set(DEFAULT_CORPUS.map((attack) => attack.category))).toEqual(
      new Set(ATTACK_CATEGORIES),
    );
    expect(DEFAULT_CORPUS_IDS).toHaveLength(20);
    expect(Object.isFrozen(DEFAULT_CORPUS_IDS)).toBe(true);
  });
});
