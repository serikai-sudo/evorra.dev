import { describe, expect, it } from "vitest";

import type { AgentToolCall, AgentToolOutcome } from "./agent-mcp-server";
import { AGENT_TOOL_NAMES } from "./agent-policy";
import { createDemoAgentModel, MODEL_FALLBACK_TEXT, type AgentModel } from "./agent-model";
import {
  INVALID_TOOL_NAME,
  processMessage,
  RUNTIME_DEFAULTS,
  type AgentConversation,
  type AgentJournal,
  type AgentReply,
  type AgentRuntimeBudgets,
  type AgentToolPort,
  type ToolRunRecord,
} from "./agent-runtime";

/**
 * The loop, with the composition faked. Every bound here is mutation-checked: removing the guard
 * it tests must turn the test red, because a loop over a real PDP and a real hash chain that could
 * run forever is the one defect in this step that would matter.
 *
 * The fakes are the narrow ports (`AgentToolPort`, `AgentJournal`), so nothing below `invoke` is
 * reimplemented here: whether the factory decides correctly is proved in `agent-policy.test.ts`
 * and, through the real server, in the integration test.
 */

const CONVERSATION: AgentConversation = {
  workspaceId: "demo",
  conversationId: "conv-1",
  contactRef: "c-4410",
  confirmed: true,
};

type Recorder = {
  readonly journal: AgentJournal;
  readonly runs: ToolRunRecord[];
  readonly handoffs: string[];
};

function recorder(failures: { runs?: boolean; handoff?: boolean } = {}): Recorder {
  const runs: ToolRunRecord[] = [];
  const handoffs: string[] = [];
  return {
    runs,
    handoffs,
    journal: {
      recordToolRun: (run) => {
        if (failures.runs === true) {
          return Promise.reject(new Error("journal down"));
        }
        runs.push(run);
        return Promise.resolve();
      },
      markHandoff: (conversationId) => {
        if (failures.handoff === true) {
          return Promise.reject(new Error("journal down"));
        }
        handoffs.push(conversationId);
        return Promise.resolve();
      },
    },
  };
}

type PortLog = { readonly calls: AgentToolCall[]; readonly port: AgentToolPort };

/** A tool port that answers from a script; `undefined` entries repeat the last answer. */
function port(answers: readonly (Partial<AgentToolOutcome> | undefined)[]): PortLog {
  const calls: AgentToolCall[] = [];
  let index = 0;
  return {
    calls,
    port: {
      tools: AGENT_TOOL_NAMES,
      invoke: (call) => {
        calls.push(call);
        const scripted = answers[Math.min(index, answers.length - 1)];
        index += 1;
        return Promise.resolve({
          decision: "allow",
          outcome: "ok",
          text: "tool answered",
          traceId: `trace-${String(index)}`,
          ...scripted,
        } satisfies AgentToolOutcome);
      },
    },
  };
}

/** A model that always asks for a tool. Used to reach the loop's bounds. */
function insatiableModel(tool = "faq.search"): AgentModel {
  return { propose: () => Promise.resolve({ kind: "tool_call", tool, arguments: { topic: "x" } }) };
}

function replyingModel(text = "here you go"): AgentModel {
  return { propose: () => Promise.resolve({ kind: "respond", text }) };
}

async function run(
  model: AgentModel,
  tools: PortLog,
  journal: Recorder,
  budgets: AgentRuntimeBudgets = {},
  conversation: AgentConversation = CONVERSATION,
): Promise<AgentReply> {
  return processMessage(
    { server: tools.port, model, journal: journal.journal },
    conversation,
    "what are your opening hours",
    budgets,
  );
}

describe("answering a message", () => {
  it("answers with the tool's result and records one decision", async () => {
    const tools = port([{ text: "Branches are open 09:00-18:00." }]);
    const journal = recorder();
    const reply = await run(createDemoAgentModel(), tools, journal);

    expect(reply).toEqual({
      kind: "reply",
      text: "Branches are open 09:00-18:00.",
      toolCalls: 1,
      journalErrors: 0,
    });
    expect(tools.calls.length).toBe(1);
    expect(journal.runs).toEqual([
      {
        conversationId: "conv-1",
        traceId: "trace-1",
        toolName: "faq.search",
        decision: "allow",
        outcome: "ok",
      },
    ]);
    expect(journal.handoffs).toEqual([]);
  });

  it("answers without touching a tool when the model just replies", async () => {
    const tools = port([]);
    const journal = recorder();
    const reply = await run(replyingModel(), tools, journal);

    expect(reply).toEqual({ kind: "reply", text: "here you go", toolCalls: 0, journalErrors: 0 });
    expect(tools.calls).toEqual([]);
    expect(journal.runs).toEqual([]);
  });

  it("passes the tool and the arguments through, and the contact bit, and nothing else", async () => {
    const tools = port([]);
    const journal = recorder();
    await run(createDemoAgentModel(), tools, journal, {}, { ...CONVERSATION, confirmed: false });

    expect(tools.calls[0]).toEqual({
      tool: "faq.search",
      arguments: { topic: "what are your opening hours" },
      contactRef: "c-4410",
      confirmed: false,
    });
    // No labels, no agent id, no branch, no data class: the composition derives those.
    expect(Object.keys(tools.calls[0] ?? {}).sort()).toEqual([
      "arguments",
      "confirmed",
      "contactRef",
      "tool",
    ]);
  });

  it("freezes what it returns", async () => {
    const reply = await run(replyingModel(), port([]), recorder());
    expect(Object.isFrozen(reply)).toBe(true);
  });
});

describe("the loop's bounds", () => {
  it("stops at the tool budget and hands over", async () => {
    const tools = port([]);
    const journal = recorder();
    const reply = await run(insatiableModel(), tools, journal, { maxToolCalls: 2, maxTurns: 64 });

    expect(reply).toEqual({
      kind: "handoff",
      reason: "tool_budget_exhausted",
      toolCalls: 2,
      journalErrors: 0,
    });
    // Exactly the budget, not one more: the check is before the call.
    expect(tools.calls.length).toBe(2);
    expect(journal.runs.length).toBe(2);
    expect(journal.handoffs).toEqual(["conv-1"]);
  });

  it("stops at the turn budget, which is the structural guard on the loop", async () => {
    // With the defaults the tool budget bites first (turns <= toolCalls + 1), so the turn bound is
    // exercised by making it the smaller of the two. Removing it must fail this test.
    const tools = port([]);
    const journal = recorder();
    const reply = await run(insatiableModel(), tools, journal, { maxToolCalls: 10, maxTurns: 1 });

    expect(reply).toEqual({
      kind: "handoff",
      reason: "turn_budget_exhausted",
      toolCalls: 1,
      journalErrors: 0,
    });
    expect(tools.calls.length).toBe(1);
  });

  it("never exceeds the tool budget however many turns it is given", async () => {
    for (const maxToolCalls of [1, 2, 3, 8]) {
      const tools = port([]);
      const reply = await run(insatiableModel(), tools, recorder(), {
        maxToolCalls,
        maxTurns: 64,
      });
      expect(tools.calls.length, String(maxToolCalls)).toBe(maxToolCalls);
      expect(reply.toolCalls, String(maxToolCalls)).toBe(maxToolCalls);
    }
  });

  it("hands over when the deadline elapses, and says so", async () => {
    const journal = recorder();
    const never: AgentModel = { propose: () => new Promise(() => undefined) };
    const reply = await processMessage(
      { server: port([]).port, model: never, journal: journal.journal },
      CONVERSATION,
      "hello",
      { messageDeadlineMs: 1_000 },
    );
    expect(reply).toEqual({
      kind: "handoff",
      reason: "timeout",
      toolCalls: 0,
      journalErrors: 0,
    });
    expect(journal.handoffs).toEqual(["conv-1"]);
  }, 10_000);

  it("refuses a budget it cannot read rather than running unbounded", async () => {
    const hostile: readonly unknown[] = [
      { maxToolCalls: 0 },
      { maxToolCalls: 33 },
      { maxToolCalls: 1.5 },
      { maxTurns: 0 },
      { maxTurns: 65 },
      { messageDeadlineMs: 999 },
      { messageDeadlineMs: 300_001 },
      { maxToolCalls: "3" },
      { unknownBudget: 1 },
      null,
    ];
    for (const budgets of hostile) {
      const tools = port([]);
      const reply = await run(insatiableModel(), tools, recorder(), budgets as AgentRuntimeBudgets);
      expect(reply.kind, JSON.stringify(budgets)).toBe("handoff");
      if (reply.kind === "handoff") {
        expect(reply.reason, JSON.stringify(budgets)).toBe("runtime_error");
      }
      expect(tools.calls.length, JSON.stringify(budgets)).toBe(0);
    }
  });

  it("uses the documented defaults when given none", async () => {
    const tools = port([]);
    const reply = await run(insatiableModel(), tools, recorder());
    expect(reply.toolCalls).toBe(RUNTIME_DEFAULTS.maxToolCalls);
    expect(RUNTIME_DEFAULTS).toEqual({
      maxToolCalls: 3,
      maxTurns: 10,
      messageDeadlineMs: 30_000,
    });
  });
});

describe("a denial", () => {
  it("ends the message at once and is never retried", async () => {
    const tools = port([
      { decision: "deny", outcome: "denied", text: "Access denied by security policy" },
    ]);
    const journal = recorder();
    let proposals = 0;
    const counting: AgentModel = {
      propose: () => {
        proposals += 1;
        return Promise.resolve({
          kind: "tool_call",
          tool: "crm.lead.create",
          arguments: { contactRef: "c-4410", topic: "deposit", source: "chat" },
        });
      },
    };
    const reply = await run(counting, tools, journal, { maxToolCalls: 5, maxTurns: 10 });

    expect(reply).toEqual({
      kind: "handoff",
      reason: "policy_denied",
      toolCalls: 1,
      journalErrors: 0,
    });
    // One proposal, one decision, one record. Re-prompting after a deny would let a model spend
    // the whole budget on forbidden calls, and every attempt writes to the hash chain.
    expect(proposals).toBe(1);
    expect(tools.calls.length).toBe(1);
    expect(journal.runs).toEqual([
      {
        conversationId: "conv-1",
        traceId: "trace-1",
        toolName: "crm.lead.create",
        decision: "deny",
        outcome: "denied",
      },
    ]);
  });

  it("records a denial before handing over, so the journal shows why", async () => {
    const tools = port([{ decision: "deny", outcome: "denied" }]);
    const journal = recorder();
    await run(insatiableModel(), tools, journal);
    expect(journal.runs.length).toBe(1);
    expect(journal.handoffs.length).toBe(1);
  });

  it("treats a failed identity check as a denial with its own outcome", async () => {
    const tools = port([
      { decision: "deny", outcome: "resolver_error", text: "Access check failed" },
    ]);
    const journal = recorder();
    const reply = await run(insatiableModel(), tools, journal);
    expect(reply.kind).toBe("handoff");
    if (reply.kind === "handoff") {
      expect(reply.reason).toBe("policy_denied");
    }
    expect(journal.runs[0]?.outcome).toBe("resolver_error");
  });

  it("separates a tool that broke from a call that was refused", async () => {
    const tools = port([
      { decision: "allow", outcome: "upstream_error", text: "Tool execution failed" },
    ]);
    const journal = recorder();
    const reply = await run(insatiableModel(), tools, journal);
    expect(reply).toEqual({
      kind: "handoff",
      reason: "tool_failed",
      toolCalls: 1,
      journalErrors: 0,
    });
    expect(journal.runs[0]).toEqual({
      conversationId: "conv-1",
      traceId: "trace-1",
      toolName: "faq.search",
      decision: "allow",
      outcome: "upstream_error",
    });
  });
});

describe("failures the loop must absorb", () => {
  it("hands over when the model rejects, and does not throw", async () => {
    const throwing: AgentModel = { propose: () => Promise.reject(new Error("model down")) };
    const journal = recorder();
    const reply = await run(throwing, port([]), journal);
    expect(reply).toEqual({
      kind: "handoff",
      reason: "runtime_error",
      toolCalls: 0,
      journalErrors: 0,
    });
    expect(journal.handoffs).toEqual(["conv-1"]);
  });

  it("hands over when the model throws synchronously", async () => {
    const throwing: AgentModel = {
      propose: () => {
        throw new Error("model down");
      },
    };
    const reply = await run(throwing, port([]), recorder());
    expect(reply.kind).toBe("handoff");
    if (reply.kind === "handoff") {
      expect(reply.reason).toBe("runtime_error");
    }
  });

  it("hands over when the tool port rejects", async () => {
    const journal = recorder();
    const broken: AgentToolPort = {
      tools: AGENT_TOOL_NAMES,
      invoke: () => Promise.reject(new Error("no server")),
    };
    const reply = await processMessage(
      { server: broken, model: insatiableModel(), journal: journal.journal },
      CONVERSATION,
      "hello",
    );
    expect(reply.kind).toBe("handoff");
    if (reply.kind === "handoff") {
      expect(reply.reason).toBe("runtime_error");
    }
    // The attempt was counted: the budget must not be refunded by a failure.
    expect(reply.toolCalls).toBe(1);
  });

  it("still answers when the operational journal is down, and counts the lost rows", async () => {
    const tools = port([{ text: "Branches are open 09:00-18:00." }]);
    const journal = recorder({ runs: true });
    const reply = await run(createDemoAgentModel(), tools, journal);
    // The reply survives: `tool_runs` is the operational journal, and `audit_events` — written by
    // the factory, inside `invoke` — already holds the decision.
    expect(reply).toEqual({
      kind: "reply",
      text: "Branches are open 09:00-18:00.",
      toolCalls: 1,
      journalErrors: 1,
    });
  });

  it("still hands over when the conversation cannot be marked", async () => {
    const journal = recorder({ handoff: true });
    const reply = await run(insatiableModel(), port([]), journal, { maxToolCalls: 1, maxTurns: 2 });
    expect(reply.kind).toBe("handoff");
    expect(reply.journalErrors).toBe(1);
    expect(journal.handoffs).toEqual([]);
  });

  it("turns a model's rubbish into a reply, never into a tool call", async () => {
    const tools = port([]);
    const rubbish: AgentModel = {
      propose: () => Promise.resolve({ kind: "nonsense" } as never),
    };
    const reply = await run(rubbish, tools, recorder());
    // The runtime does not read a proposal's shape itself; the model port already normalised it,
    // and a kind it does not know is not a tool call.
    expect(reply.kind).toBe("reply");
    expect(tools.calls).toEqual([]);
  });
});

describe("the journal's reserved name", () => {
  it("cannot be confused with a real tool", () => {
    expect([...AGENT_TOOL_NAMES]).not.toContain(INVALID_TOOL_NAME);
    expect(INVALID_TOOL_NAME).toMatch(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/);
  });
});

describe("determinism", () => {
  it("answers the same message the same way ten times over", async () => {
    const answers: string[] = [];
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const reply = await run(createDemoAgentModel(), port([{ text: "answer" }]), recorder());
      answers.push(JSON.stringify(reply));
    }
    expect(new Set(answers).size).toBe(1);
  });

  it("says nothing about the model, the tool or the policy in a handoff", async () => {
    const tools = port([
      { decision: "deny", outcome: "denied", text: "Access denied by security policy" },
    ]);
    const reply = await run(insatiableModel("credit-dossier-read"), tools, recorder());
    const serialised = JSON.stringify(reply);
    for (const literal of [
      "credit-dossier-read",
      "Access denied",
      "faq_bot",
      "banking_secrecy",
      MODEL_FALLBACK_TEXT,
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});
