import { Pool } from "pg";
import { describe, expect, it } from "vitest";

import { createDatabase } from "./client";

describe("createDatabase", () => {
  it("survives an idle-client error instead of crashing the process", async () => {
    // The pool connects lazily: no connection is attempted here.
    const { db, close } = createDatabase("postgres://user:placeholder@127.0.0.1:5432/db");
    const client: unknown = Reflect.get(db, "$client");
    if (!(client instanceof Pool)) {
      throw new Error("expected the drizzle client to wrap a pg Pool");
    }
    expect(client.listenerCount("error")).toBeGreaterThan(0);
    expect(() => client.emit("error", new Error("terminating connection"))).not.toThrow();
    await close();
  });
});
