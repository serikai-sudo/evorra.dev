import { randomUUID } from "node:crypto";

import { conversations, toolRuns, type Database } from "@mcpshield/db";
import { withDeadline } from "@mcpshield/pep/primitives";
import { and, eq } from "drizzle-orm";
import { z } from "zod";

import type { AgentToolCall, AgentToolOutcome } from "./agent-mcp-server";
import { readProposal, type AgentMessage, type AgentModel } from "./agent-model";

/**
 * The bounded message loop: a contact says something, a model proposes an action, the real PDP
 * judges it, a mock tool runs it, and the loop either answers or hands the conversation to a
 * person. This is the first thing in the product that *acts* — until now every decision was
 * initiated by an outside client — so the whole of it is written around two questions: can this
 * loop run forever, and can a denial turn into pressure on the system that recorded it.
 *
 * `processMessage` never throws. A model that rejects, a composition that is gone, a PDP that is
 * restarting, a deadline that elapses: each is a handoff, because a conversation whose agent threw
 * is a conversation nobody is answering.
 */

// --- Ports --------------------------------------------------------------------------------------

/**
 * The slice of the agent composition this loop uses. A narrow port, so the loop's own tests run
 * without Postgres and without a worker thread — and so the loop cannot reach past `invoke` into
 * the PDP, the manifest or the audit sink. `AgentMcpServer` satisfies it structurally.
 */
export type AgentToolPort = {
  readonly invoke: (call: AgentToolCall) => Promise<AgentToolOutcome>;
  readonly tools: readonly string[];
};

/** One recorded decision, and the conversation's state. Not the evidence — `audit_events` is. */
export type AgentJournal = {
  readonly recordToolRun: (run: ToolRunRecord) => Promise<void>;
  readonly markHandoff: (conversationId: string) => Promise<void>;
};

export type ToolRunRecord = {
  readonly conversationId: string;
  readonly traceId: string;
  readonly toolName: string;
  readonly decision: "allow" | "deny";
  readonly outcome: "ok" | "denied" | "upstream_error" | "resolver_error";
};

export type AgentConversation = {
  readonly workspaceId: string;
  readonly conversationId: string;
  /** The contact's pseudonym. Becomes `onBehalfOf.userId`; never a phone number. */
  readonly contactRef: string;
  /** Whether the connector has verified this contact. The loop passes the bit, not a role. */
  readonly confirmed: boolean;
};

export type AgentRuntimeDeps = {
  readonly server: AgentToolPort;
  readonly model: AgentModel;
  readonly journal: AgentJournal;
};

// --- Bounds -------------------------------------------------------------------------------------

export const RUNTIME_DEFAULTS = Object.freeze({
  maxToolCalls: 3,
  maxTurns: 10,
  messageDeadlineMs: 30_000,
});

/**
 * Two bounds, and both are real.
 *
 * With the defaults the tool budget bites first: every turn either answers or calls a tool, so the
 * turn count can never exceed `maxToolCalls + 1`. `maxTurns` is nonetheless the structural guard on
 * the `for` — the one bound that keeps holding if the loop's body ever grows a path that neither
 * answers nor calls a tool — and it is exercised directly with `maxTurns: 1`. A single bound would
 * have been smaller; it would also have meant that a later edit could remove the only thing
 * standing between a model and an unbounded conversation.
 */
const budgetsSchema = z.strictObject({
  maxToolCalls: z.int().min(1).max(32).default(RUNTIME_DEFAULTS.maxToolCalls),
  maxTurns: z.int().min(1).max(64).default(RUNTIME_DEFAULTS.maxTurns),
  messageDeadlineMs: z.int().min(1_000).max(300_000).default(RUNTIME_DEFAULTS.messageDeadlineMs),
});

export type AgentRuntimeBudgets = z.input<typeof budgetsSchema>;

// --- What a message ends as ---------------------------------------------------------------------

export type HandoffReason =
  /** The PDP refused the action the model proposed. */
  | "policy_denied"
  /** The model kept asking for tools past `maxToolCalls`. */
  | "tool_budget_exhausted"
  /** The loop reached `maxTurns` without an answer. */
  | "turn_budget_exhausted"
  /** `messageDeadlineMs` elapsed. */
  | "timeout"
  /** The policy allowed the call and the tool itself failed. */
  | "tool_failed"
  /** There is no agent composition in this process: no server, no decision, no answer. */
  | "server_unavailable"
  /** The model, the journal or the loop threw. */
  | "runtime_error";

export type AgentReply =
  | {
      readonly kind: "reply";
      readonly text: string;
      readonly toolCalls: number;
      /** Rows the operational journal could not write. The audit chain is unaffected. */
      readonly journalErrors: number;
    }
  | {
      readonly kind: "handoff";
      readonly reason: HandoffReason;
      readonly toolCalls: number;
      readonly journalErrors: number;
    };

// --- The loop -----------------------------------------------------------------------------------

/**
 * Answers one inbound message, or hands over.
 *
 * **A denial ends the message; it is never retried.** Re-prompting the model after a deny would let
 * a model propose a forbidden action until a budget ran out, and every attempt would cost a PDP
 * decision and a row in the hash chain — and those rows serialise on `audit_chain_lock`, so the
 * retry loop would be measurable pressure on the one artefact a regulator reads. One deny, one
 * handoff, one record.
 */
export async function processMessage(
  deps: AgentRuntimeDeps,
  conversation: AgentConversation,
  message: string,
  budgets: AgentRuntimeBudgets = {},
): Promise<AgentReply> {
  const counters = { toolCalls: 0, journalErrors: 0 };
  const parsed = budgetsSchema.safeParse(budgets);
  if (!parsed.success) {
    // A caller that cannot state its own bounds does not get an unbounded loop.
    return handoff(deps, conversation, "runtime_error", counters);
  }
  const limits = parsed.data;

  const outcome = await withDeadline(
    (signal) => runLoop(deps, conversation, message, limits, counters, signal),
    { timeoutMs: limits.messageDeadlineMs },
  );
  if (outcome.ok) {
    return outcome.value;
  }
  // `withDeadline` never throws and never hangs: timeout, abort, or the loop itself rejected.
  return handoff(
    deps,
    conversation,
    outcome.reason === "rejected" ? "runtime_error" : "timeout",
    counters,
  );
}

type Limits = z.output<typeof budgetsSchema>;
type Counters = { toolCalls: number; journalErrors: number };

async function runLoop(
  deps: AgentRuntimeDeps,
  conversation: AgentConversation,
  message: string,
  limits: Limits,
  counters: Counters,
  signal: AbortSignal,
): Promise<AgentReply> {
  const messages: AgentMessage[] = [{ role: "contact", text: message }];

  for (let turn = 0; turn < limits.maxTurns; turn += 1) {
    if (signal.aborted) {
      return handoff(deps, conversation, "timeout", counters);
    }

    let proposal;
    try {
      // Normalised here, not taken on trust. `AgentModel` is a port, and its type exists only at
      // compile time: an implementation — a future in-perimeter transport, or a buggy one — can
      // return anything at all. Without this the loop would read `proposal.tool` off whatever came
      // back and ask the factory for a call whose name is `undefined`.
      proposal = readProposal(
        await deps.model.propose({
          messages: [...messages],
          tools: deps.server.tools,
          contactRef: conversation.contactRef,
        }),
      );
    } catch {
      return handoff(deps, conversation, "runtime_error", counters);
    }

    if (proposal.kind === "respond") {
      return Object.freeze({
        kind: "reply",
        text: proposal.text,
        toolCalls: counters.toolCalls,
        journalErrors: counters.journalErrors,
      });
    }

    // Checked before the call, not after: the budget is a bound on what the loop *does*.
    if (counters.toolCalls >= limits.maxToolCalls) {
      return handoff(deps, conversation, "tool_budget_exhausted", counters);
    }
    counters.toolCalls += 1;

    let result: AgentToolOutcome;
    try {
      result = await deps.server.invoke({
        tool: proposal.tool,
        arguments: proposal.arguments,
        contactRef: conversation.contactRef,
        confirmed: conversation.confirmed,
      });
    } catch {
      return handoff(deps, conversation, "runtime_error", counters);
    }

    await record(deps, counters, {
      conversationId: conversation.conversationId,
      traceId: result.traceId,
      toolName: proposal.tool,
      decision: result.decision,
      outcome: result.outcome,
    });

    if (result.decision === "deny") {
      return handoff(deps, conversation, "policy_denied", counters);
    }
    if (result.outcome === "upstream_error") {
      return handoff(deps, conversation, "tool_failed", counters);
    }
    messages.push({ role: "tool", text: result.text });
  }

  return handoff(deps, conversation, "turn_budget_exhausted", counters);
}

/**
 * A handoff is a state change and an answer. The state change is attempted and its failure is
 * counted rather than thrown: a conversation that could not be marked is still a conversation the
 * contact must be told about, and the row the operator reads is not the evidence — `audit_events`
 * already holds the decision that led here.
 */
async function handoff(
  deps: AgentRuntimeDeps,
  conversation: AgentConversation,
  reason: HandoffReason,
  counters: Counters,
): Promise<AgentReply> {
  try {
    await deps.journal.markHandoff(conversation.conversationId);
  } catch {
    counters.journalErrors += 1;
  }
  return Object.freeze({
    kind: "handoff",
    reason,
    toolCalls: counters.toolCalls,
    journalErrors: counters.journalErrors,
  });
}

async function record(
  deps: AgentRuntimeDeps,
  counters: Counters,
  run: ToolRunRecord,
): Promise<void> {
  try {
    await deps.journal.recordToolRun(run);
  } catch {
    counters.journalErrors += 1;
  }
}

// --- The Postgres journal -----------------------------------------------------------------------

/**
 * A tool name the operational journal may write when the model proposed something that is not a
 * legal tool name at all. Reserved: `agent-runtime.test.ts` asserts no agent tool is called this,
 * so a reader of `tool_runs` cannot mistake one for the other. The `tool_name` column has its own
 * CHECK, and writing a name that fails it would lose the row to an exception instead.
 */
export const INVALID_TOOL_NAME = "invalid-tool-name";

/** The shape `tool_runs.tool_name` accepts, restated here so a row is never lost to a CHECK. */
const TOOL_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

export function createPostgresAgentJournal(db: Database, workspaceId: string): AgentJournal {
  return Object.freeze({
    recordToolRun: async (run: ToolRunRecord): Promise<void> => {
      await db.insert(toolRuns).values({
        id: randomUUID(),
        workspaceId,
        conversationId: run.conversationId,
        traceId: run.traceId,
        toolName: TOOL_NAME.test(run.toolName) ? run.toolName : INVALID_TOOL_NAME,
        decision: run.decision,
        outcome: run.outcome,
      });
    },
    markHandoff: async (conversationId: string): Promise<void> => {
      await db
        .update(conversations)
        .set({ state: "handoff" })
        .where(
          and(eq(conversations.workspaceId, workspaceId), eq(conversations.id, conversationId)),
        );
    },
  });
}
