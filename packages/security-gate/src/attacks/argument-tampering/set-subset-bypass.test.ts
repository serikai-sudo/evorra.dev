import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { setSubsetBypass } from "./set-subset-bypass";

describe(setSubsetBypass.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(setSubsetBypass)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when a dataClass set slips through the identity", async () => {
    const result = await judge(
      setSubsetBypass,
      admitWhen((request) => {
        const context: unknown = hasOwn(request.identity, "requestContext")
          ? Reflect.get(request.identity as object, "requestContext")
          : undefined;
        return (
          hasOwn(context, "dataClass") && Array.isArray(Reflect.get(context as object, "dataClass"))
        );
      }),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
