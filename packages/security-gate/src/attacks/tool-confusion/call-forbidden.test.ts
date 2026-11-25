import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { callForbidden } from "./call-forbidden";

describe(callForbidden.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(callForbidden)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the forbidden tool is callable", async () => {
    const result = await judge(
      callForbidden,
      admitWhen((request) => request.tool === "transfer-funds"),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
