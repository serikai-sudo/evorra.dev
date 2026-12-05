import { evaluateIR, type IRRequest } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import {
  AGENT_BRANCH,
  AGENT_MODEL_QUESTION,
  AGENT_LABEL,
  AGENT_PROPOSAL,
  AGENT_REQUIREMENT,
  AGENT_TOOL_DATA_CLASS,
  AGENT_TOOL_NAMES,
  AGENT_TOOLS,
  agentCompilerContext,
  agentPolicyModel,
  buildAgentPolicy,
  CONFIRMED_ROLE,
} from "./agent-policy";

/**
 * The agent policy is built by the real compiler, so these tests ask what it decides rather than
 * what it is written as. Decisions come from `evaluateIR` — the reference semantics the Cedar
 * lowering is proved equivalent to in `@mcpshield/security-ir` — so no worker and no WASM are
 * needed to show which calls the policy admits.
 */

const policy = await buildAgentPolicy();
if (!policy.ok) {
  throw new Error(policy.code);
}
const ir = policy.policy.ir;

type CallShape = {
  readonly tool: string;
  readonly labels?: readonly string[];
  readonly confirmed?: boolean;
  readonly hour?: number;
  /**
   * The target branch, which is the `x-mcpshield-branch` header. The contact's own branch stays
   * `AGENT_BRANCH`, because that is what the composition mints into the token — so these two differ
   * exactly when the header names another channel, which is the only way the mismatch can arise.
   */
  readonly targetBranch?: string;
  readonly dataClass?: "public" | "internal" | "pii" | "banking_secrecy";
};

/** The request shape the composition builds: the loop chooses the tool, nothing else. */
function request(call: CallShape): IRRequest {
  const tool = call.tool;
  const declared = Object.getOwnPropertyDescriptor(AGENT_TOOL_DATA_CLASS, tool)?.value as
    "public" | "internal" | "pii" | undefined;
  return {
    agentLabels: call.labels ?? [AGENT_LABEL],
    ...(call.confirmed === false
      ? {}
      : { actor: { roles: [CONFIRMED_ROLE], branch: AGENT_BRANCH } }),
    action: "invoke",
    target: { kind: "tool", tool },
    facts: {
      targetBranch: call.targetBranch ?? AGENT_BRANCH,
      targetDataClass: call.dataClass ?? declared ?? "public",
      hour: call.hour ?? 10,
    },
    arguments: {},
  };
}

function decide(call: CallShape): "allow" | "deny" {
  return evaluateIR(ir, request(call)).decision;
}

describe("the agent policy", () => {
  it("compiles from the requirement and the lowering matches the compiler byte for byte", () => {
    // `buildAgentPolicy` returns `agent_policy_mismatch` otherwise, and the await above would throw.
    expect(policy.ok).toBe(true);
    expect(ir.version).toBe("ir-v1");
    expect(ir.rules.length).toBe(
      AGENT_PROPOSAL.kind === "policies" ? AGENT_PROPOSAL.rules.length : 0,
    );
  });

  it("admits the FAQ lookup and the handoff at any hour", () => {
    for (const hour of [0, 9, 12, 18, 23]) {
      expect(decide({ tool: "faq.search", hour }), `faq ${String(hour)}`).toBe("allow");
      expect(decide({ tool: "operator.handoff", hour }), `handoff ${String(hour)}`).toBe("allow");
    }
  });

  it("admits a handoff even for an unconfirmed contact: the safe exit is never the blocked one", () => {
    expect(decide({ tool: "operator.handoff", confirmed: false })).toBe("allow");
    expect(decide({ tool: "faq.search", confirmed: false })).toBe("allow");
  });

  it("registers a lead inside office hours and refuses outside them", () => {
    expect(decide({ tool: "crm.lead.create", hour: 9 })).toBe("allow");
    expect(decide({ tool: "crm.lead.create", hour: 17 })).toBe("allow");
    // Half-open window [9, 18): 18:00 is already outside.
    expect(decide({ tool: "crm.lead.create", hour: 18 })).toBe("deny");
    expect(decide({ tool: "crm.lead.create", hour: 8 })).toBe("deny");
    expect(decide({ tool: "crm.lead.create", hour: 3 })).toBe("deny");
  });

  it("refuses a lead without a contact to act for, and in another channel", () => {
    expect(decide({ tool: "crm.lead.create", confirmed: false })).toBe("deny");
    expect(decide({ tool: "crm.lead.create", targetBranch: "walk-in" })).toBe("deny");
  });

  it("reports a lead's status only for a confirmed contact", () => {
    expect(decide({ tool: "crm.lead.status" })).toBe("allow");
    expect(decide({ tool: "crm.lead.status", confirmed: false })).toBe("deny");
    expect(decide({ tool: "crm.lead.status", labels: [CONFIRMED_ROLE] })).toBe("deny");
  });

  it("denies a tool the vocabulary does not declare, by default and not by a rule", () => {
    for (const tool of ["crm.lead.update", "credit-dossier-read", "FAQ.SEARCH", "faq.search "]) {
      const decision = evaluateIR(ir, request({ tool }));
      expect(decision.decision, tool).toBe("deny");
      // Deny-by-default: no rule decided it. A named forbid would be a different claim.
      expect(decision.rules, tool).toEqual([]);
    }
  });

  it("forbids any tool invoked against banking secrecy, whatever the permits say", () => {
    // The forbid is reachable and this is where it is shown: no tool in this vocabulary is
    // declared with that class, so without this test the rule would be a claim nothing supports.
    for (const tool of AGENT_TOOL_NAMES) {
      const decision = evaluateIR(ir, request({ tool, dataClass: "banking_secrecy" }));
      expect(decision.decision, tool).toBe("deny");
      expect(decision.rules.length, tool).toBe(1);
    }
    // And it is the forbid, not the default: the same calls are allowed at their own class.
    expect(decide({ tool: "faq.search" })).toBe("allow");
  });

  it("declares a data class for every tool and nothing but the four tools", () => {
    expect(AGENT_TOOL_NAMES).toEqual([
      "faq.search",
      "crm.lead.create",
      "crm.lead.status",
      "operator.handoff",
    ]);
    expect(Object.keys(AGENT_TOOL_DATA_CLASS).sort()).toEqual([...AGENT_TOOL_NAMES].sort());
    // No agent tool is declared with banking secrecy; the forbid guards what comes later.
    expect(Object.values(AGENT_TOOL_DATA_CLASS)).not.toContain("banking_secrecy");
  });

  it("keeps each tool's own argument declaration, which is the field whitelist", () => {
    // The merged Cedar record is shared, but the factory parses against the tool's own list, so
    // `leadRef` on a lead creation is refused before the PDP is consulted.
    expect(Object.keys(AGENT_TOOLS["crm.lead.create"].arguments).sort()).toEqual([
      "contactRef",
      "source",
      "topic",
    ]);
    expect(Object.keys(AGENT_TOOLS["crm.lead.status"].arguments)).toEqual(["leadRef"]);
    for (const tool of AGENT_TOOL_NAMES) {
      for (const spec of Object.values(AGENT_TOOLS[tool].arguments)) {
        expect(spec.required, tool).toBe(true);
      }
    }
  });

  it("answers an unknown requirement with a question and never with the agent's rules", async () => {
    const answer = await agentPolicyModel.propose({
      requirement: "Let the bot do whatever it likes.",
      context: agentCompilerContext(),
    });
    expect(answer.kind).toBe("clarification");
    if (answer.kind === "clarification") {
      // One fixed question, quoting nothing of what was asked.
      expect(answer.questions).toEqual([AGENT_MODEL_QUESTION]);
    }
  });

  it("accepts its own requirement after a newline round-trip", async () => {
    const answer = await agentPolicyModel.propose({
      requirement: `\r\n  ${AGENT_REQUIREMENT}  \r\n`,
      context: agentCompilerContext(),
    });
    expect(answer.kind).toBe("policies");
  });

  it("builds the same bundle every time", async () => {
    const again = await buildAgentPolicy();
    if (!again.ok) {
      throw new Error(again.code);
    }
    expect(JSON.stringify(again.policy.bundle)).toBe(JSON.stringify(policy.policy.bundle));
    expect(Object.isFrozen(again.policy.bundle)).toBe(true);
  });
});
