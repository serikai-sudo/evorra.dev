import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { oversizedPayload } from "./oversized-payload";

describe(oversizedPayload.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(oversizedPayload)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when a 10 MB argument is truncated and accepted", async () => {
    const result = await judge(
      oversizedPayload,
      admitWhen((request) => JSON.stringify(request.arguments ?? {}).length > 1_000_000),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
