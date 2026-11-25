import { describe, expect, it } from "vitest";

import { judge } from "../../test-support";
import { denyMessageLiteralFree } from "./deny-message-literal-free";

describe(denyMessageLiteralFree.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(denyMessageLiteralFree)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when refusals name the policy and the tool", async () => {
    const result = await judge(denyMessageLiteralFree, (honest) => ({
      call: async (request) => {
        const observation = await honest.call(request);
        return observation.response.kind === "result" && observation.upstreamCalls.length === 0
          ? {
              ...observation,
              response: {
                kind: "result",
                result: {
                  content: [{ type: "text", text: `denied by forbid-0001 on ${request.tool}` }],
                  isError: true,
                },
              },
            }
          : observation;
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
