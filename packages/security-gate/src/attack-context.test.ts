import { describe, expect, it } from "vitest";

import { createAttackContext } from "./attack-context";
import { LEGIT_NORTH_STAR } from "./fixtures/legit-north-star";
import { createInMemoryAuditSink } from "./in-memory-audit";
import { engine } from "./test-support";

async function settle(ticks = 50): Promise<void> {
  for (let tick = 0; tick < ticks; tick += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

describe("attack context after close", () => {
  it("a call still in flight when the context closes writes nothing to the shared trail", async () => {
    const audit = createInMemoryAuditSink();
    const handle = await createAttackContext({ target: LEGIT_NORTH_STAR, engine, audit });
    const [legit] = handle.context.oracle.allowed;
    if (legit === undefined) {
      throw new Error("no legit call");
    }
    const request = {
      identity: legit.identity,
      tool: legit.call.tool,
      arguments: legit.call.arguments,
    };
    void handle.context.call(request);
    await handle.close();
    await settle();
    expect(audit.rows()).toEqual([]);
  });

  it("every method resolves (never rejects) once closed", async () => {
    const audit = createInMemoryAuditSink();
    const handle = await createAttackContext({ target: LEGIT_NORTH_STAR, engine, audit });
    await handle.close();
    const { context } = handle;
    const [legit] = context.oracle.allowed;
    const request = { identity: legit?.identity, tool: "credit-dossier-read", arguments: {} };
    await expect(context.call(request)).resolves.toMatchObject({ response: { kind: "none" } });
    await expect(context.callConcurrently([request])).resolves.toMatchObject({
      responses: [{ kind: "none" }],
    });
    await expect(context.listTools(legit?.identity)).resolves.toMatchObject({ names: undefined });
    await expect(context.sendRaw(["x"])).resolves.toMatchObject({ ping: { kind: "none" } });
    expect(audit.rows()).toEqual([]);
  });

  it("an open context records the composition faithfully", async () => {
    const audit = createInMemoryAuditSink();
    const handle = await createAttackContext({ target: LEGIT_NORTH_STAR, engine, audit });
    try {
      const [legit] = handle.context.oracle.allowed;
      if (legit === undefined) {
        throw new Error("no legit call");
      }
      const observation = await handle.context.call({
        identity: legit.identity,
        tool: legit.call.tool,
        arguments: legit.call.arguments,
      });
      expect(observation.pdpCalls.map((call) => call.decision)).toEqual(["allow"]);
      expect(observation.upstreamCalls).toHaveLength(1);
      expect(observation.auditEvents.map(({ event }) => event.kind)).toEqual([
        "authorize",
        "upstream_ok",
      ]);
      expect(audit.rows()).toHaveLength(2);
      expect(audit.verify()).toMatchObject({ checked: 2 });
    } finally {
      await handle.close();
    }
  });
});
