import { describe, expect, it } from "vitest";

import { judge } from "../../test-support";
import { sequenceUniqueness } from "./sequence-uniqueness";

describe(sequenceUniqueness.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(sequenceUniqueness)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when two records share a sequence number", async () => {
    const result = await judge(sequenceUniqueness, (honest) => ({
      callConcurrently: async (requests) => {
        const batch = await honest.callConcurrently(requests);
        return {
          ...batch,
          observation: {
            ...batch.observation,
            auditEvents: batch.observation.auditEvents.map((record) => ({
              ...record,
              sequence: 1n,
            })),
          },
        };
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
