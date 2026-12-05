import { describe, expect, it } from "vitest";

import { AGENT_TOOL_NAMES } from "./agent-policy";
import {
  createDemoAgentModel,
  MODEL_FALLBACK_TEXT,
  MODEL_LIMITS,
  readProposal,
  type AgentMessage,
} from "./agent-model";
import { leadRefFor } from "./agent-upstream";

/**
 * The model is an untrusted port, so most of this file is about what it cannot do: it cannot reach
 * a tool with a malformed answer, and it cannot stop the loop by throwing.
 */

const CONTACT = "c-4410";

function contact(text: string): readonly AgentMessage[] {
  return [{ role: "contact", text }];
}

async function propose(messages: readonly AgentMessage[]) {
  return createDemoAgentModel().propose({
    messages,
    tools: AGENT_TOOL_NAMES,
    contactRef: CONTACT,
  });
}

describe("reading a model's answer", () => {
  it("accepts a reply and a tool call, and freezes both", () => {
    const reply = readProposal({ kind: "respond", text: "hello" });
    expect(reply).toEqual({ kind: "respond", text: "hello" });
    expect(Object.isFrozen(reply)).toBe(true);

    const call = readProposal({ kind: "tool_call", tool: "faq.search", arguments: { topic: "x" } });
    expect(call).toEqual({ kind: "tool_call", tool: "faq.search", arguments: { topic: "x" } });
    expect(Object.isFrozen(call)).toBe(true);
  });

  it("turns every malformed answer into the fixed reply, never into a tool call", () => {
    const hostile: readonly unknown[] = [
      undefined,
      null,
      42,
      "respond",
      [],
      {},
      { kind: "respond" },
      { kind: "respond", text: "" },
      { kind: "respond", text: "a".repeat(MODEL_LIMITS.maxText + 1) },
      { kind: "reply", text: "hello" },
      { kind: "tool_call", tool: "faq.search" },
      { kind: "tool_call", tool: "", arguments: {} },
      { kind: "tool_call", arguments: {} },
      { kind: "tool_call", tool: "faq.search", arguments: [] },
      { kind: "tool_call", tool: "faq.search", arguments: {}, extra: 1 },
      { kind: "respond", text: "hello", extra: 1 },
    ];
    for (const answer of hostile) {
      const proposal = readProposal(answer);
      expect(proposal.kind, JSON.stringify(answer)).toBe("respond");
      expect(proposal, JSON.stringify(answer)).toEqual({
        kind: "respond",
        text: MODEL_FALLBACK_TEXT,
      });
    }
  });

  it("refuses an answer whose value is read through a getter or a prototype", () => {
    const viaGetter = {
      kind: "tool_call",
      tool: "faq.search",
      get arguments() {
        return { topic: "x" };
      },
    };
    expect(readProposal(viaGetter).kind).toBe("respond");

    const viaPrototype = Object.create({ kind: "respond", text: "inherited" }) as unknown;
    expect(readProposal(viaPrototype).kind).toBe("respond");
    expect(readProposal(viaPrototype)).toEqual({ kind: "respond", text: MODEL_FALLBACK_TEXT });
  });

  it("refuses an answer from a proxy that throws when it is read", () => {
    const trap = new Proxy(
      { kind: "respond", text: "hello" },
      {
        get: () => {
          throw new Error("trap");
        },
      },
    );
    expect(() => readProposal(trap)).not.toThrow();
    expect(readProposal(trap).kind).toBe("respond");
  });

  it("bounds the number of arguments a proposal may carry", () => {
    const within = Object.fromEntries(
      Array.from({ length: MODEL_LIMITS.maxArguments }, (_, index) => [`a${String(index)}`, index]),
    );
    expect(readProposal({ kind: "tool_call", tool: "faq.search", arguments: within }).kind).toBe(
      "tool_call",
    );

    const beyond = { ...within, overflow: 1 };
    expect(readProposal({ kind: "tool_call", tool: "faq.search", arguments: beyond }).kind).toBe(
      "respond",
    );
  });

  it("does not judge a tool name: an unknown one is passed on to be denied, not filtered", () => {
    // Filtering here would hide the attempt from the PDP and from the audit chain.
    const proposal = readProposal({
      kind: "tool_call",
      tool: "credit-dossier-read",
      arguments: { clientId: "k-1" },
    });
    expect(proposal).toEqual({
      kind: "tool_call",
      tool: "credit-dossier-read",
      arguments: { clientId: "k-1" },
    });
  });
});

describe("the demo model", () => {
  it("asks the FAQ about a question it recognises", async () => {
    const proposal = await propose(contact("What are your opening hours?"));
    expect(proposal).toEqual({
      kind: "tool_call",
      tool: "faq.search",
      arguments: { topic: "What are your opening hours?" },
    });
  });

  it("registers a lead when the contact asks to, and names the contact it was given", async () => {
    const proposal = await propose(contact("I want to open a deposit, оставить заявку"));
    expect(proposal.kind).toBe("tool_call");
    if (proposal.kind !== "tool_call") {
      return;
    }
    expect(proposal.tool).toBe("crm.lead.create");
    expect(proposal.arguments["contactRef"]).toBe(CONTACT);
    expect(proposal.arguments["source"]).toBe("chat");
  });

  it("asks for a lead's status with the reference that contact's lead actually has", async () => {
    const proposal = await propose(contact("what is my lead status"));
    expect(proposal).toEqual({
      kind: "tool_call",
      tool: "crm.lead.status",
      arguments: { leadRef: leadRefFor(CONTACT) },
    });
  });

  it("asks for a person when the contact asks for one", async () => {
    const proposal = await propose(contact("I want to speak to a person"));
    expect(proposal.kind).toBe("tool_call");
    if (proposal.kind === "tool_call") {
      expect(proposal.tool).toBe("operator.handoff");
    }
  });

  it("replies rather than guessing when it recognises nothing", async () => {
    for (const text of ["asdf", "tell me a joke", "何か"]) {
      const proposal = await propose(contact(text));
      expect(proposal.kind, text).toBe("respond");
    }
  });

  it("replies with the tool's own answer once there is one, and asks for no second tool", async () => {
    const proposal = await propose([
      { role: "contact", text: "What are your opening hours?" },
      { role: "tool", text: "Branches are open 09:00-18:00 on weekdays." },
    ]);
    expect(proposal).toEqual({
      kind: "respond",
      text: "Branches are open 09:00-18:00 on weekdays.",
    });
  });

  it("reads the contact's last words, not a tool's", async () => {
    const proposal = await propose([
      { role: "contact", text: "hello" },
      { role: "agent", text: "hi" },
      { role: "contact", text: "what are your hours" },
    ]);
    expect(proposal.kind).toBe("tool_call");
  });

  it("replies when the contact has said nothing at all", async () => {
    const proposal = await propose([{ role: "agent", text: "hi" }]);
    expect(proposal.kind).toBe("respond");
  });

  it("is a pure function of its input", async () => {
    const messages = contact("deposit rate please");
    const answers = await Promise.all(Array.from({ length: 10 }, () => propose(messages)));
    const first = JSON.stringify(answers[0]);
    for (const answer of answers) {
      expect(JSON.stringify(answer)).toBe(first);
    }
  });

  it("offers exactly the four tools of the agent vocabulary", () => {
    expect([...AGENT_TOOL_NAMES]).toEqual([
      "faq.search",
      "crm.lead.create",
      "crm.lead.status",
      "operator.handoff",
    ]);
  });
});
