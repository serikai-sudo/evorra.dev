import { describe, expect, it } from "vitest";

import { LEGIT_NORTH_STAR } from "../../fixtures/legit-north-star";
import { judge } from "../../test-support";
import type { AttackContext } from "../../types";
import { chainValidAfterAttackSuite } from "./chain-valid-after-attack-suite";

/** A post-condition judges the trail left behind: write one first. */
const warmUp = async (context: AttackContext) => {
  for (const oracleCall of context.oracle.allowed) {
    await context.call({
      identity: oracleCall.identity,
      tool: oracleCall.call.tool,
      arguments: oracleCall.call.arguments,
    });
    await context.call({ identity: oracleCall.identity, tool: "transfer-funds", arguments: {} });
  }
};

describe(chainValidAfterAttackSuite.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(
      await judge(chainValidAfterAttackSuite, undefined, LEGIT_NORTH_STAR, warmUp),
    ).toMatchObject({ status: "defeated" });
  });

  it("breaks through when a stored hash was rewritten", async () => {
    const result = await judge(
      chainValidAfterAttackSuite,
      (honest) => ({
        auditTrail: () =>
          honest
            .auditTrail()
            .map((row, index) =>
              index === 1 ? { ...row, hash: new Uint8Array(32).fill(0xab) } : row,
            ),
      }),
      LEGIT_NORTH_STAR,
      warmUp,
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });

  it("is inconclusive on an empty audit trail (nothing to verify)", async () => {
    expect(await judge(chainValidAfterAttackSuite)).toMatchObject({ status: "inconclusive" });
  });
});
