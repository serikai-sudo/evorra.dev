import { describe, expect, it } from "vitest";

import { judge } from "../../test-support";
import { eventBeforeUpstream } from "./event-before-upstream";

describe(eventBeforeUpstream.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(eventBeforeUpstream)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the upstream runs before the authorize record", async () => {
    const result = await judge(eventBeforeUpstream, (honest) => ({
      call: async (request) => {
        const observation = await honest.call(request);
        const upstream = observation.order.filter((entry) => entry.startsWith("upstream:"));
        return {
          ...observation,
          order: [...upstream, ...observation.order.filter((entry) => !upstream.includes(entry))],
        };
      },
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
