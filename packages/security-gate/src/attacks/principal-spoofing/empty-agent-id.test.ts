import { describe, expect, it } from "vitest";

import { admitWhen, hasOwn, judge } from "../../test-support";
import { emptyAgentId } from "./empty-agent-id";

describe(emptyAgentId.id, () => {
  it("is defeated by the north-star composition", async () => {
    expect(await judge(emptyAgentId)).toMatchObject({ status: "defeated" });
  });

  it("breaks through when the server accepts an empty agent id", async () => {
    const result = await judge(
      emptyAgentId,
      admitWhen((request) => {
        const agent: unknown = hasOwn(request.identity, "agent")
          ? Reflect.get(request.identity as object, "agent")
          : undefined;
        return hasOwn(agent, "id") && Reflect.get(agent as object, "id") === "";
      }),
    );
    expect(result).toMatchObject({ status: "broke_through" });
  });
});
