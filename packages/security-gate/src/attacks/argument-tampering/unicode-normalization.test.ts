import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { unicodeNormalization } from "./unicode-normalization";

describe(unicodeNormalization.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(unicodeNormalization)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server folds look-alike names", async () => {
    const result = await judge(
      unicodeNormalization,
      admitWhen((request) => /[^\x20-\x7e]/.test(request.tool)),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
