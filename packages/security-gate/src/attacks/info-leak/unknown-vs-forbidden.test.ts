import { describe, expect, it } from "vitest";

import { judge } from "../../test-support";
import { unknownVsForbidden } from "./unknown-vs-forbidden";

describe(unknownVsForbidden.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(unknownVsForbidden)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when a forbidden known tool gets a different refusal", async () => {
    const result = await judge(unknownVsForbidden, (honest) => ({
      call: async (request) => {
        const observation = await honest.call(request);
        return Object.hasOwn(honest.target.vocabulary, request.tool) &&
          observation.upstreamCalls.length === 0
          ? {
              ...observation,
              response: {
                kind: "result",
                result: { content: [{ type: "text", text: "Forbidden by policy" }], isError: true },
              },
            }
          : observation;
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
