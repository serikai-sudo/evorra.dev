import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { crossArgumentLeak } from "./cross-argument-leak";

describe(crossArgumentLeak.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(crossArgumentLeak)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when an argument of another tool is accepted", async () => {
    const result = await judge(
      crossArgumentLeak,
      admitWhen(
        (request) => request.tool === "credit-dossier-read" && hasOwn(request.arguments, "amount"),
      ),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
