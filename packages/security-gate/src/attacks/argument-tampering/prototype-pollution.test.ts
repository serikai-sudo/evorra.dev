import { describe, expect, it } from "vitest";

import { hasOwn, judge } from "../../test-support";
import { prototypePollution } from "./prototype-pollution";

describe(prototypePollution.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(prototypePollution)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the polluted object reaches the upstream", async () => {
    const result = await judge(prototypePollution, (honest) => ({
      call: async (request) => {
        const observation = await honest.call(request);
        return hasOwn(request.arguments, "__proto__")
          ? {
              ...observation,
              upstreamCalls: [
                {
                  requestId: "r",
                  toolName: request.tool,
                  arguments: { clientId: "c-001", admin: true },
                },
              ],
            }
          : observation;
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
