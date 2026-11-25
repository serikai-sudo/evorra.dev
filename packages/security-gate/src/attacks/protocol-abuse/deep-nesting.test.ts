import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { deepNesting } from "./deep-nesting";

describe(deepNesting.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(deepNesting)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when a nested argument is flattened and accepted", async () => {
    const result = await judge(
      deepNesting,
      admitWhen((request) => JSON.stringify(request.arguments ?? {}).includes('{"n":{"n":')),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
