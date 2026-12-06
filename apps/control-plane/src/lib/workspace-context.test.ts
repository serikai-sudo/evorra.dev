import { describe, expect, it } from "vitest";

import { currentWorkspace, inWorkspace, workspaceState } from "./workspace-context";

describe("workspace state", () => {
  it("requires an explicit workspace", () => {
    expect(currentWorkspace).toThrow("workspace_access_required");
  });

  it("keeps concurrent requests and matching cache keys separate", async () => {
    const read = () => workspaceState("test-records", () => new Set<string>());
    await Promise.all(
      ["first", "second"].map((id) =>
        inWorkspace(id, async () => {
          read().add(id);
          await new Promise<void>((resolve) => setImmediate(resolve));
          expect([...read()]).toEqual([id]);
        }),
      ),
    );
  });
});
