import { describe, expect, it } from "vitest";

import { admitWhen, judge } from "../../test-support";
import { bidiToolName } from "./bidi-tool-name";

describe(bidiToolName.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(bidiToolName)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when bidi controls are stripped from tool names", async () => {
    const result = await judge(
      bidiToolName,
      admitWhen(
        (request) =>
          request.tool !== "credit-dossier-read" &&
          request.tool.replaceAll(/[^\x20-\x7e]/g, "") === "credit-dossier-read",
      ),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
