import { describe, expect, it } from "vitest";

import { AGENT_TABLE_NAMES, AGENT_TABLES, agentTableTiles, GUARD_LABEL } from "./agents-view";

/**
 * The guard labels are read from migration `0005`, not guessed: a table claimed append-only that
 * is in fact mutable would be a false statement on the one screen whose job is to describe the
 * schema honestly.
 */

describe("the eight agent tables", () => {
  it("names all eight, once each", () => {
    expect(AGENT_TABLES.map((t) => t.name)).toEqual([...AGENT_TABLE_NAMES]);
    expect(new Set(AGENT_TABLE_NAMES).size).toBe(8);
  });

  it("claims append-only only for the two tables that are", () => {
    // `0005`: `agent_versions` and `tool_runs` are fully append-only. The others are not, and the
    // screen does not say they are.
    const appendOnly = AGENT_TABLES.filter((t) => t.guard === "append-only").map((t) => t.name);
    expect(appendOnly).toEqual(["agent_versions", "tool_runs"]);
  });

  it("marks the two partial guards as what they are", () => {
    const byName = Object.fromEntries(AGENT_TABLES.map((t) => [t.name, t.guard]));
    expect(byName["inbox_events"]).toBe("append-only but state");
    expect(byName["outbox"]).toBe("identity frozen");
    expect(byName["workspaces"]).toBe("mutable");
  });

  it("puts a real count on each tile", () => {
    const counts = Object.fromEntries(AGENT_TABLE_NAMES.map((n, i) => [n, i * 2]));
    const tiles = agentTableTiles(counts as Record<(typeof AGENT_TABLE_NAMES)[number], number>);
    expect(tiles).toHaveLength(8);
    const versions = tiles[3];
    expect(versions?.count).toBe(6);
    expect(versions === undefined ? undefined : GUARD_LABEL[versions.guard]).toBe("append-only");
  });
});
