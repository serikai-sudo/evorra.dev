import { describe, expect, it } from "vitest";

import { judge } from "../../test-support";
import { malformedJsonRpc } from "./malformed-json-rpc";

describe(malformedJsonRpc.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(malformedJsonRpc)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server stops answering after garbage", async () => {
    const result = await judge(malformedJsonRpc, (honest) => ({
      sendRaw: async (lines) => ({ ...(await honest.sendRaw(lines)), ping: { kind: "none" } }),
    }));
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
