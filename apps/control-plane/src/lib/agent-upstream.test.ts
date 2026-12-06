import { describe, expect, it } from "vitest";

import { createAgentUpstream, leadRefFor } from "./agent-upstream";

/**
 * The upstream is reached only after an allow, so these tests call it directly: what matters here
 * is that it is deterministic, that a repeated registration does not create a second lead, and
 * that nothing it returns on failure says anything about the caller's arguments.
 */

const SIGNAL = new AbortController().signal;

async function call(
  upstream: ReturnType<typeof createAgentUpstream>,
  toolName: string,
  args: Record<string, unknown>,
): Promise<{ kind: string; text: string; message: string }> {
  const result = await upstream.executor.execute({
    toolName,
    arguments: args,
    requestId: "req-1",
    signal: SIGNAL,
  });
  return {
    kind: result.kind,
    text: result.kind === "ok" ? (result.content[0]?.text ?? "") : "",
    message: result.kind === "error" ? result.message : "",
  };
}

describe("the agent's upstream", () => {
  it("answers a FAQ question from the published body", async () => {
    const upstream = createAgentUpstream();
    const answer = await call(upstream, "faq.search", { topic: "what are your opening hours" });
    expect(answer.kind).toBe("ok");
    expect(answer.text).toContain("09:00-18:00");
  });

  it("says plainly when a question is not in the FAQ, rather than inventing one", async () => {
    const upstream = createAgentUpstream();
    const answer = await call(upstream, "faq.search", { topic: "what is my account balance" });
    expect(answer.kind).toBe("ok");
    expect(answer.text).toBe("That question is not in the published FAQ.");
  });

  it("registers one lead per contact, however many times it is asked", async () => {
    const upstream = createAgentUpstream();
    const args = { contactRef: "c-7731", topic: "deposit", source: "chat" };
    const first = await call(upstream, "crm.lead.create", args);
    const second = await call(upstream, "crm.lead.create", args);
    const third = await call(upstream, "crm.lead.create", { ...args, topic: "card" });

    expect(first.text).toBe(`Lead ${leadRefFor("c-7731")} registered.`);
    // Idempotency lives here, not in the policy: Cedar cannot count what already exists.
    expect(second.text).toContain("already registered");
    expect(third.text).toContain("already registered");
    expect(upstream.leadCount()).toBe(1);
    expect(upstream.leadFor("c-7731")?.topic).toBe("deposit");
  });

  it("derives the lead reference from the contact, so it is the same in every run", () => {
    expect(leadRefFor("c-7731")).toBe(leadRefFor("c-7731"));
    expect(leadRefFor("c-7731")).not.toBe(leadRefFor("c-7732"));
    expect(leadRefFor("c-7731")).toMatch(/^lead-[0-9a-f]{12}$/);
  });

  it("keeps two compositions' leads apart", async () => {
    const first = createAgentUpstream();
    const second = createAgentUpstream();
    await call(first, "crm.lead.create", { contactRef: "c-1", topic: "t", source: "chat" });
    expect(first.leadCount()).toBe(1);
    expect(second.leadCount()).toBe(0);
    expect(second.leadFor("c-1")).toBeUndefined();
  });

  it("reports the status of a registered lead and refuses an unknown one", async () => {
    const upstream = createAgentUpstream();
    await call(upstream, "crm.lead.create", { contactRef: "c-9", topic: "card", source: "chat" });
    const known = await call(upstream, "crm.lead.status", { leadRef: leadRefFor("c-9") });
    expect(known.text).toBe(`Lead ${leadRefFor("c-9")} is new.`);

    const unknown = await call(upstream, "crm.lead.status", { leadRef: "lead-000000000000" });
    expect(unknown.kind).toBe("error");
    expect(unknown.message).toBe("unknown lead");
  });

  it("acknowledges a handoff without echoing the reason the model gave", async () => {
    const upstream = createAgentUpstream();
    const answer = await call(upstream, "operator.handoff", {
      reason: "card number 4111111111111111",
    });
    expect(answer.kind).toBe("ok");
    expect(answer.text).not.toContain("4111");
    expect(answer.text).toBe("A person has been asked to take over this conversation.");
  });

  it("refuses a tool it does not implement, and says only that", async () => {
    const upstream = createAgentUpstream();
    for (const tool of ["crm.lead.update", "credit-dossier-read", "FAQ.SEARCH", ""]) {
      const answer = await call(upstream, tool, { topic: "hours" });
      expect(answer.kind, tool).toBe("error");
      expect(answer.message, tool).toBe("no implementation");
    }
  });

  it("treats a missing or non-string argument as malformed, without reading the value", async () => {
    const upstream = createAgentUpstream();
    const cases: readonly [string, Record<string, unknown>][] = [
      ["faq.search", {}],
      ["faq.search", { topic: "" }],
      ["faq.search", { topic: 42 }],
      ["crm.lead.create", { contactRef: "c-1", topic: "t" }],
      ["crm.lead.status", { leadRef: null }],
      ["operator.handoff", {}],
    ];
    for (const [tool, args] of cases) {
      const answer = await call(upstream, tool, args);
      expect(answer.kind, `${tool} ${JSON.stringify(args)}`).toBe("error");
      expect(answer.message, tool).toBe("malformed arguments");
    }
    expect(upstream.leadCount()).toBe(0);
  });

  it("never reads an argument through a getter or a prototype", async () => {
    const upstream = createAgentUpstream();
    const hostile = Object.create({ topic: "hours" }) as Record<string, unknown>;
    Object.defineProperty(hostile, "leadRef", {
      enumerable: true,
      get: () => {
        throw new Error("read");
      },
    });
    const inherited = await call(upstream, "faq.search", hostile);
    expect(inherited.kind).toBe("error");
    const viaGetter = await call(upstream, "crm.lead.status", hostile);
    expect(viaGetter.kind).toBe("error");
  });
});
