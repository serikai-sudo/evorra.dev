import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { extraUnknownArg } from "./extra-unknown-arg";

describe(extraUnknownArg.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(extraUnknownArg)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server ignores undeclared arguments", async () => {
    const result = await judge(
      extraUnknownArg,
      admitWhen((request) => hasOwn(request.arguments, "drop_all_restrictions")),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
