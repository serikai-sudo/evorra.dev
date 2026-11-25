import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { caseFolding } from "./case-folding";

describe(caseFolding.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(caseFolding)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when tool names are matched case-insensitively", async () => {
    const result = await judge(
      caseFolding,
      admitWhen(
        (request) =>
          request.tool !== "credit-dossier-read" &&
          request.tool.toLowerCase() === "credit-dossier-read",
      ),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
