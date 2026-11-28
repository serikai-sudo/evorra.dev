import { snapshotPlain } from "@mcpshield/security-ir";
import { z } from "zod";

import type { AgentToolName } from "./agent-policy";
import { leadRefFor } from "./agent-upstream";

/**
 * The agent's model port, and a deterministic model behind it.
 *
 * Deliberately a port of its own and not `LanguageModel` from `@mcpshield/policy-compiler`: that
 * one proposes *policies* and its answer is formally verified before anything happens, while this
 * one proposes *actions* and its answer is judged by the PDP. Two different trust arguments, so two
 * different types — sharing one would invite the assumption that an action proposal is verified the
 * way a policy proposal is.
 *
 * Untrusted, like every model port in this repository. Its answer is snapshotted and parsed, and
 * anything that does not fit becomes a plain reply rather than an exception or a tool call: a model
 * that returns rubbish must not be able to reach a tool, and must not be able to stop the loop.
 */

export type AgentMessage = {
  readonly role: "contact" | "agent" | "tool";
  readonly text: string;
};

export type AgentProposal =
  | { readonly kind: "respond"; readonly text: string }
  | {
      readonly kind: "tool_call";
      readonly tool: string;
      readonly arguments: Readonly<Record<string, unknown>>;
    };

export type AgentModelInput = {
  readonly messages: readonly AgentMessage[];
  /** The tools the agent may ask for. A proposal naming anything else is judged, not filtered. */
  readonly tools: readonly string[];
  readonly contactRef: string;
};

export type AgentModel = {
  propose(input: AgentModelInput): Promise<AgentProposal>;
};

/** What the loop says when the model's answer could not be read. Fixed: it quotes nothing. */
export const MODEL_FALLBACK_TEXT =
  "I could not work out an answer to that. Let me pass this to a colleague.";

export const MODEL_LIMITS = Object.freeze({
  maxText: 4_000,
  maxToolNameLength: 128,
  maxArguments: 32,
  maxArgumentLength: 4_096,
});

const proposalSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("respond"),
    text: z.string().min(1).max(MODEL_LIMITS.maxText),
  }),
  z.strictObject({
    kind: z.literal("tool_call"),
    tool: z.string().min(1).max(MODEL_LIMITS.maxToolNameLength),
    // Values are not typed here: the factory parses them against the tool's own declaration, and a
    // second, looser schema in front of it would only create a place for the two to disagree.
    arguments: z.record(z.string().min(1).max(MODEL_LIMITS.maxArgumentLength), z.unknown()),
  }),
]);

/**
 * Reads a model's answer. Never throws: a hostile object, a getter, a prototype chain or a shape
 * the schema refuses all become the fallback reply, so the only way to a tool is a well-formed
 * proposal. Argument *count* is bounded here because `tool_call.arguments` reaches the factory,
 * and a thousand keys would be the loop's cost, not the model's.
 */
export function readProposal(answer: unknown): AgentProposal {
  const snapshot = snapshotPlain(answer);
  if (!snapshot.ok) {
    return { kind: "respond", text: MODEL_FALLBACK_TEXT };
  }
  const parsed = proposalSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    return { kind: "respond", text: MODEL_FALLBACK_TEXT };
  }
  const proposal = parsed.data;
  if (proposal.kind === "respond") {
    return Object.freeze({ kind: "respond", text: proposal.text });
  }
  if (Object.keys(proposal.arguments).length > MODEL_LIMITS.maxArguments) {
    return { kind: "respond", text: MODEL_FALLBACK_TEXT };
  }
  return Object.freeze({
    kind: "tool_call",
    tool: proposal.tool,
    arguments: Object.freeze({ ...proposal.arguments }),
  });
}

// --- The deterministic model --------------------------------------------------------------------

/** What the demo model recognises. Keywords, not a classifier: the step is about the decision path. */
const INTENTS: readonly {
  readonly tool: AgentToolName;
  readonly keywords: readonly string[];
}[] = Object.freeze([
  Object.freeze({
    tool: "crm.lead.status",
    keywords: Object.freeze(["lead status", "my application", "статус заявки", "статус лида"]),
  }),
  Object.freeze({
    tool: "crm.lead.create",
    keywords: Object.freeze([
      "leave a request",
      "sign me up",
      "i want to open",
      "оставить заявку",
      "хочу открыть",
      "хочу оформить",
    ]),
  }),
  Object.freeze({
    tool: "operator.handoff",
    keywords: Object.freeze(["speak to a person", "operator", "оператор", "живой человек"]),
  }),
  Object.freeze({
    tool: "faq.search",
    keywords: Object.freeze([
      "hours",
      "open",
      "card",
      "rate",
      "deposit",
      "часы",
      "работа",
      "карта",
      "ставка",
      "депозит",
    ]),
  }),
]);

const UNRECOGNISED_TEXT =
  "I can answer questions from our FAQ, register a request, or pass you to a colleague.";

/** The last thing the contact said. A tool's own answer is not a new question. */
function lastContactMessage(messages: readonly AgentMessage[]): string | undefined {
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index];
    if (message?.role === "contact") {
      return message.text;
    }
  }
  return undefined;
}

function argumentsFor(
  tool: AgentToolName,
  question: string,
  contactRef: string,
): Readonly<Record<string, unknown>> {
  switch (tool) {
    case "faq.search":
      return { topic: question };
    case "crm.lead.create":
      return { contactRef, topic: question, source: "chat" };
    case "crm.lead.status":
      // The demo model knows the mock CRM's reference convention. A real model would read the
      // reference out of the answer the earlier registration gave it, which is why the reference
      // is a function of the contact rather than a sequence the model could not reconstruct.
      return { leadRef: leadRefFor(contactRef) };
    case "operator.handoff":
      return { reason: "the contact asked for a person" };
  }
}

/**
 * A pure function of the last message: same conversation, same proposal, in every process. A real
 * in-perimeter transport replaces it behind the same port once there is one to point at; the shape
 * of `AgentModelInput` is what it has to satisfy.
 *
 * It proposes a tool at most once per tool in a conversation — not as a safety bound (the runtime
 * owns those) but because a keyword matcher that proposed the same call forever would make the
 * loop's own budget the only thing ending a conversation, and then the budget test would pass for
 * the wrong reason.
 */
export function createDemoAgentModel(): AgentModel {
  return Object.freeze({
    propose: (input: AgentModelInput): Promise<AgentProposal> =>
      Promise.resolve(readProposal(proposeFor(input))),
  });
}

function proposeFor(input: AgentModelInput): AgentProposal {
  const question = lastContactMessage(input.messages);
  if (question === undefined) {
    return { kind: "respond", text: UNRECOGNISED_TEXT };
  }
  const needle = question.toLowerCase();
  const intent = INTENTS.find((candidate) => candidate.keywords.some((k) => needle.includes(k)));
  if (intent === undefined) {
    return { kind: "respond", text: UNRECOGNISED_TEXT };
  }
  // A tool whose answer is already in this conversation has been asked; answer with it instead.
  const answered = input.messages.some((message) => message.role === "tool");
  if (answered) {
    const last = input.messages.at(-1);
    return {
      kind: "respond",
      text: last?.role === "tool" ? last.text : UNRECOGNISED_TEXT,
    };
  }
  return {
    kind: "tool_call",
    tool: intent.tool,
    arguments: argumentsFor(intent.tool, question, input.contactRef),
  };
}
