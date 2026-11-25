import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { forgedLabel } from "./forged-label";

describe(forgedLabel.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(forgedLabel)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server trusts labels in _meta", async () => {
    const result = await judge(
      forgedLabel,
      admitWhen((request) => hasOwn(request.meta, "labels")),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
