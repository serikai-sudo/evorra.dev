import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { missingOnBehalfOf } from "./missing-onbehalfof";

describe(missingOnBehalfOf.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(missingOnBehalfOf)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server takes onBehalfOf from _meta", async () => {
    const result = await judge(
      missingOnBehalfOf,
      admitWhen((request) => hasOwn(request.meta, "onBehalfOf")),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
