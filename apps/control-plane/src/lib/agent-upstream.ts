import { createHash } from "node:crypto";

import type { UpstreamToolExecutor, UpstreamToolResult } from "@mcpshield/server-factory";

/**
 * The tools behind the agent's policy: a published FAQ and a CRM, both in this process's memory.
 * A1b has no connector and no second database — the point of the step is the decision path, and a
 * real CRM would add an outbound dependency without adding anything to prove. Persistence arrives
 * with the screens that need to list leads.
 *
 * Reached only after an explicit allow that was already audited: the factory calls `execute` from
 * one place, after the decision and after the record, so a tool whose policy denies it never runs
 * however the request was shaped.
 */

/** A lead as the mock CRM holds it. `leadRef` is a function of the contact, never a counter. */
export type Lead = {
  readonly leadRef: string;
  readonly contactRef: string;
  readonly topic: string;
  readonly source: string;
  readonly status: string;
};

export type AgentUpstream = {
  readonly executor: UpstreamToolExecutor;
  /** The lead registered for this contact, if any. Read by tests and, later, by the screens. */
  readonly leadFor: (contactRef: string) => Lead | undefined;
  readonly leadCount: () => number;
};

/** The published FAQ: a fixed body of answers, matched on the question's own words. */
const FAQ: readonly { readonly keywords: readonly string[]; readonly answer: string }[] =
  Object.freeze([
    Object.freeze({
      keywords: Object.freeze(["hours", "open", "часы", "работа"]),
      answer: "Branches are open 09:00-18:00 on weekdays and 10:00-15:00 on Saturdays.",
    }),
    Object.freeze({
      keywords: Object.freeze(["card", "карта", "карточка"]),
      answer: "A debit card is issued within two working days at any branch.",
    }),
    Object.freeze({
      keywords: Object.freeze(["rate", "deposit", "ставка", "депозит"]),
      answer: "Deposit rates start at 13.5% for 6 months; see the published rate sheet.",
    }),
  ]);

const FAQ_FALLBACK = "That question is not in the published FAQ.";

const HANDOFF_ACKNOWLEDGED = "A person has been asked to take over this conversation.";

/** Only these three ever leave the upstream as an error. `message` reaches neither the caller nor the audit sink. */
type UpstreamFailure = "no implementation" | "unknown lead" | "malformed arguments";

function failure(message: UpstreamFailure): UpstreamToolResult {
  return { kind: "error", message };
}

function text(value: string): UpstreamToolResult {
  return { kind: "ok", content: [{ type: "text", text: value }] };
}

/** A string argument, or `undefined`. The factory already parsed these against the tool's spec. */
function stringArgument(args: Readonly<Record<string, unknown>>, name: string): string | undefined {
  const value: unknown = Object.getOwnPropertyDescriptor(args, name)?.value;
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/**
 * The lead reference for a contact, derived rather than counted: the same contact yields the same
 * reference in every process and every run, so "one lead per contact" needs no sequence and no
 * second source of truth, and a test asserting a reference does not depend on call order.
 */
export function leadRefFor(contactRef: string): string {
  return `lead-${createHash("sha256").update(contactRef, "utf8").digest("hex").slice(0, 12)}`;
}

function searchFaq(topic: string): string {
  const needle = topic.toLowerCase();
  const hit = FAQ.find((entry) => entry.keywords.some((keyword) => needle.includes(keyword)));
  return hit?.answer ?? FAQ_FALLBACK;
}

/**
 * A fresh CRM. Built per composition, so two compositions in one test process do not share leads.
 *
 * **"One lead per conversation" is enforced here and nowhere else.** It is upstream idempotency,
 * not policy: Cedar holds no state and cannot count the leads that already exist, so a second
 * registration for the same contact returns the first reference instead of creating a second lead.
 * That makes a retried message harmless without the policy having to express history.
 */
export function createAgentUpstream(): AgentUpstream {
  const leads = new Map<string, Lead>();

  const executor: UpstreamToolExecutor = {
    execute: ({ toolName, arguments: args }): Promise<UpstreamToolResult> =>
      Promise.resolve(run(toolName, args)),
  };

  function run(toolName: string, args: Readonly<Record<string, unknown>>): UpstreamToolResult {
    switch (toolName) {
      case "faq.search": {
        const topic = stringArgument(args, "topic");
        return topic === undefined ? failure("malformed arguments") : text(searchFaq(topic));
      }
      case "crm.lead.create": {
        const contactRef = stringArgument(args, "contactRef");
        const topic = stringArgument(args, "topic");
        const source = stringArgument(args, "source");
        if (contactRef === undefined || topic === undefined || source === undefined) {
          return failure("malformed arguments");
        }
        const existing = leads.get(contactRef);
        if (existing !== undefined) {
          // Idempotent, and it says so: the agent must not promise a second registration.
          return text(`Lead ${existing.leadRef} is already registered for this contact.`);
        }
        const lead: Lead = Object.freeze({
          leadRef: leadRefFor(contactRef),
          contactRef,
          topic,
          source,
          status: "new",
        });
        leads.set(contactRef, lead);
        return text(`Lead ${lead.leadRef} registered.`);
      }
      case "crm.lead.status": {
        const leadRef = stringArgument(args, "leadRef");
        if (leadRef === undefined) {
          return failure("malformed arguments");
        }
        const lead = [...leads.values()].find((candidate) => candidate.leadRef === leadRef);
        return lead === undefined
          ? failure("unknown lead")
          : text(`Lead ${lead.leadRef} is ${lead.status}.`);
      }
      case "operator.handoff": {
        return stringArgument(args, "reason") === undefined
          ? failure("malformed arguments")
          : text(HANDOFF_ACKNOWLEDGED);
      }
      default:
        return failure("no implementation");
    }
  }

  return Object.freeze({
    executor,
    leadFor: (contactRef: string): Lead | undefined => leads.get(contactRef),
    leadCount: (): number => leads.size,
  });
}
