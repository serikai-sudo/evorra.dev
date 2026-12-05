import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  AGENT_AUDIENCE,
  AGENT_IDENTITY,
  AGENT_ISSUER,
  agentArgumentsFor,
  agentOutcomeOf,
  agentProvenanceFor,
  AGENT_CALL_BUDGET_MS,
  createAgentMcpServer,
  getAgentMcpServer,
  type AgentServerUnavailable,
} from "./agent-mcp-server";
import { AGENT_LABEL, AGENT_TOOL_DATA_CLASS, AGENT_TOOL_NAMES } from "./agent-policy";
import { RUNTIME_DEFAULTS } from "./agent-runtime";
import { PROVENANCE_HEADERS, readBearerToken, readRequestProvenance } from "./mcp-server";

/**
 * The agent composition without a database and without a worker: what a misconfigured deployment
 * gets, how the request's provenance is derived, and how the factory's three fixed refusal texts
 * are read back. The whole path end to end is `agent-mcp-live.integration.test.ts`.
 */

function pemPair(): { readonly privatePem: string; readonly publicPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

const EVIDENCE = pemPair();

/** Everything the composition needs except what the case under test leaves out. */
function source(overrides: Record<string, string | undefined> = {}): Record<string, string> {
  const full: Record<string, string | undefined> = {
    DATABASE_URL: "postgres://user:pa55word@127.0.0.1:5432/evorra",
    MCPSHIELD_EVIDENCE_PRIVATE_KEY: EVIDENCE.privatePem,
    MCPSHIELD_EVIDENCE_PUBLIC_KEY: EVIDENCE.publicPem,
    MCPSHIELD_PEP_WORKER_PATH: "/nonexistent/worker.mjs",
    ...overrides,
  };
  return Object.fromEntries(
    Object.entries(full).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
}

async function codeFor(overrides: Record<string, string | undefined>): Promise<string> {
  const result = await createAgentMcpServer({ source: source(overrides) });
  return result.ok ? "ok" : result.code;
}

describe("a misconfigured agent composition", () => {
  it("says which step stopped it, and never builds half a server", async () => {
    const cases: readonly [Record<string, string | undefined>, AgentServerUnavailable][] = [
      [{ DATABASE_URL: undefined }, "database_absent"],
      [{ DATABASE_URL: "not-a-url" }, "database_invalid"],
      [{ DATABASE_URL: "http://127.0.0.1/evorra" }, "database_invalid"],
      [{ MCPSHIELD_PEP_WORKER_PATH: undefined }, "config_invalid"],
      // Relative paths are refused: webpack rewrites `import.meta.url` and Next's file tracing
      // does not copy the worker, so the path has to be stated absolutely.
      [{ MCPSHIELD_PEP_WORKER_PATH: "packages/pep/dist/worker.mjs" }, "config_invalid"],
      [{ MCPSHIELD_EVIDENCE_PRIVATE_KEY: undefined }, "evidence_invalid"],
      [{ MCPSHIELD_EVIDENCE_PUBLIC_KEY: undefined }, "evidence_invalid"],
      [{ MCPSHIELD_EVIDENCE_PRIVATE_KEY: "not-a-key" }, "evidence_invalid"],
      [{ MCPSHIELD_EVIDENCE_PUBLIC_KEY: "not-a-key" }, "evidence_invalid"],
    ];
    for (const [overrides, expected] of cases) {
      expect(await codeFor(overrides), JSON.stringify(overrides)).toBe(expected);
    }
  });

  it("stops at the worker when everything before it is in order", async () => {
    // The worker path is syntactically fine and points at nothing, so the composition gets as far
    // as starting the PDP and no further. Nothing after this line needs a real worker to test.
    expect(await codeFor({})).toBe("worker_unavailable");
  }, 60_000);

  it("never puts a configured value into the code it returns", async () => {
    const secret = "pa55word";
    const result = await createAgentMcpServer({
      source: source({
        DATABASE_URL: `postgres://u:${secret}@127.0.0.1:5432/x`,
        MCPSHIELD_PEP_WORKER_PATH: undefined,
      }),
    });
    expect(result.ok).toBe(false);
    const serialised = JSON.stringify(result);
    expect(serialised).not.toContain(secret);
    expect(serialised).not.toContain("127.0.0.1");
    expect(serialised).not.toContain("BEGIN PRIVATE KEY");
  });

  it("does not reject, whatever the source is", async () => {
    for (const bad of [{}, { DATABASE_URL: "" }, { DATABASE_URL: "postgres://" }]) {
      await expect(createAgentMcpServer({ source: bad })).resolves.toBeDefined();
    }
  });
});

describe("the process singleton", () => {
  it("builds once and remembers the outcome, failure included", () => {
    // Without `process.env` carrying a database URL this resolves to `database_absent`, and that
    // is the point: a deployment whose configuration is wrong must not rebuild the whole
    // composition on every request, and must not start a second worker while the first is starting.
    expect(getAgentMcpServer()).toBe(getAgentMcpServer());
  });
});

describe("the agent's identity", () => {
  it("has its own audience and its own issuer, separate from the bank's", () => {
    expect(AGENT_AUDIENCE).toBe("evorra-agent-runtime");
    expect(AGENT_ISSUER).toBe("evorra-agent-runtime-issuer");
    // A token minted for one of these is refused by the other composition: `expectedAudience` is a
    // scalar on both sides, so there is no list for the two to overlap in.
    expect(AGENT_AUDIENCE).not.toBe("evorra-control-plane");
  });

  it("carries exactly the label the policy's permits name", () => {
    expect([...AGENT_IDENTITY.labels]).toEqual([AGENT_LABEL]);
    expect(AGENT_IDENTITY.agentId).toBe("faq-bot");
    expect(Object.isFrozen(AGENT_IDENTITY)).toBe(true);
    expect(Object.isFrozen(AGENT_IDENTITY.labels)).toBe(true);
  });
});

describe("the provenance of an agent call", () => {
  it("is derived from the tool, so the loop cannot lower a call's data class", () => {
    for (const tool of AGENT_TOOL_NAMES) {
      const provenance = agentProvenanceFor(tool);
      expect(provenance.dataClass, tool).toBe(AGENT_TOOL_DATA_CLASS[tool]);
      expect(provenance.branch, tool).toBe(AGENT_IDENTITY.branch);
    }
  });

  it("gives an undeclared tool the most restrictive class this vocabulary uses", () => {
    // It is refused as an unknown tool either way; a permissive default would be the wrong thing
    // to be wrong by if a tool were ever added without a declaration.
    for (const tool of ["crm.lead.update", "credit-dossier-read", "", "__proto__", "toString"]) {
      expect(agentProvenanceFor(tool).dataClass, tool).toBe("pii");
    }
  });

  it("never reads a class through the prototype chain", () => {
    // `constructor` and `toString` exist on every object; a plain lookup would find them.
    expect(agentProvenanceFor("constructor").dataClass).toBe("pii");
    expect(agentProvenanceFor("valueOf").dataClass).toBe("pii");
  });
});

describe("the contact argument", () => {
  it("is the trusted one, not the one the model proposed", () => {
    // The model chooses the arguments, and `crm.lead.create` declares `contactRef`. Without this
    // the model could register a lead against another contact's reference while the token still
    // said it was acting for this one.
    const args = agentArgumentsFor(
      "crm.lead.create",
      { contactRef: "c-somebody-else", topic: "deposit", source: "chat" },
      "c-4410",
    );
    expect(args).toEqual({ contactRef: "c-4410", topic: "deposit", source: "chat" });
    expect(Object.isFrozen(args)).toBe(true);
  });

  it("is added when the model left it out, because the tool declares it", () => {
    expect(agentArgumentsFor("crm.lead.create", { topic: "t", source: "chat" }, "c-1")).toEqual({
      contactRef: "c-1",
      topic: "t",
      source: "chat",
    });
  });

  it("leaves the arguments of a tool that does not declare it exactly as they are", () => {
    for (const tool of ["faq.search", "crm.lead.status", "operator.handoff"]) {
      const requested = { topic: "t", leadRef: "l", reason: "r", contactRef: "c-spoofed" };
      // Untouched: an undeclared argument is refused by the factory before the PDP is consulted,
      // and quietly dropping it here would hide the attempt from the audit chain.
      expect(agentArgumentsFor(tool, requested, "c-1"), tool).toBe(requested);
    }
  });

  it("leaves an unknown tool's arguments alone, prototype keys included", () => {
    for (const tool of ["crm.lead.update", "__proto__", "constructor", "toString", ""]) {
      const requested = { contactRef: "c-spoofed" };
      expect(agentArgumentsFor(tool, requested, "c-1"), tool).toBe(requested);
    }
  });
});

describe("reading the factory's answer", () => {
  function body(result: unknown): string {
    return JSON.stringify({ jsonrpc: "2.0", id: "t", result });
  }

  it("maps each of the three fixed refusal texts to its own outcome", () => {
    const denied = agentOutcomeOf(
      body({
        isError: true,
        content: [{ type: "text", text: "Access denied by security policy" }],
      }),
      "t",
    );
    expect(denied).toEqual({
      decision: "deny",
      outcome: "denied",
      text: "Access denied by security policy",
      traceId: "t",
    });

    const checkFailed = agentOutcomeOf(
      body({ isError: true, content: [{ type: "text", text: "Access check failed" }] }),
      "t",
    );
    expect(checkFailed.decision).toBe("deny");
    expect(checkFailed.outcome).toBe("resolver_error");

    const broke = agentOutcomeOf(
      body({ isError: true, content: [{ type: "text", text: "Tool execution failed" }] }),
      "t",
    );
    // The policy allowed it: the audit chain already holds the allow, so the row must say so.
    expect(broke).toEqual({
      decision: "allow",
      outcome: "upstream_error",
      text: "Tool execution failed",
      traceId: "t",
    });
  });

  it("reads a success as an allow with the tool's own answer", () => {
    const ok = agentOutcomeOf(body({ content: [{ type: "text", text: "open 09:00-18:00" }] }), "t");
    expect(ok).toEqual({
      decision: "allow",
      outcome: "ok",
      text: "open 09:00-18:00",
      traceId: "t",
    });
  });

  it("reads an SSE answer as well as a plain one", () => {
    const frame = `event: message\ndata: ${body({ content: [{ type: "text", text: "framed" }] })}\n\n`;
    expect(agentOutcomeOf(frame, "t").text).toBe("framed");
  });

  it("treats anything it cannot read as a check failure, never as an allow", () => {
    const unreadable: readonly string[] = [
      "",
      "not json",
      "{",
      JSON.stringify({ jsonrpc: "2.0", id: "t", error: { code: -32_602, message: "bad params" } }),
      JSON.stringify({ jsonrpc: "2.0", id: "t" }),
      JSON.stringify({ jsonrpc: "2.0", id: "t", result: null }),
      JSON.stringify({ jsonrpc: "2.0", id: "t", result: "ok" }),
      "data: \n\n",
      "event: message\n\n",
    ];
    for (const text of unreadable) {
      const outcome = agentOutcomeOf(text, "t");
      expect(outcome.decision, text).toBe("deny");
      expect(outcome.outcome, text).toBe("resolver_error");
      expect(outcome.text, text).toBe("Access check failed");
    }
  });

  it("treats an unrecognised refusal text as a check failure and does not echo it", () => {
    const odd = agentOutcomeOf(
      body({ isError: true, content: [{ type: "text", text: "card 4111111111111111 refused" }] }),
      "t",
    );
    expect(odd.outcome).toBe("resolver_error");
    expect(odd.text).toBe("Access check failed");
    expect(JSON.stringify(odd)).not.toContain("4111");
  });

  it("tolerates content that is not the shape it expects", () => {
    for (const content of [undefined, null, [], [{}], [{ text: 1 }], "text", [[]]]) {
      const outcome = agentOutcomeOf(body({ content }), "t");
      expect(outcome.decision, JSON.stringify(content)).toBe("allow");
      expect(outcome.text, JSON.stringify(content)).toBe("");
    }
  });

  it("freezes every outcome it returns", () => {
    expect(Object.isFrozen(agentOutcomeOf("", "t"))).toBe(true);
    expect(Object.isFrozen(agentOutcomeOf(body({ content: [] }), "t"))).toBe(true);
  });
});

describe("the transport readers, shared with the bank's composition", () => {
  /** The shape `invokeThrough` builds, as the SDK hands it to the resolver. */
  function context(headers: Record<string, string>): unknown {
    return {
      http: {
        req: new Request("http://127.0.0.1/agent/mcp", { method: "POST", headers }),
      },
    };
  }

  it("reads the token and the provenance an agent call sets", () => {
    const provenance = agentProvenanceFor("crm.lead.create");
    const ctx = context({
      authorization: "Bearer abc.def.ghi",
      [PROVENANCE_HEADERS.branch]: provenance.branch,
      [PROVENANCE_HEADERS.dataClass]: provenance.dataClass,
    });
    expect(readBearerToken(ctx)).toBe("abc.def.ghi");
    expect(readRequestProvenance(ctx)).toEqual({ branch: "online", dataClass: "pii" });
  });

  it("reads no hour from the transport, so the loop cannot move the policy's window", () => {
    const ctx = context({
      authorization: "Bearer abc.def.ghi",
      [PROVENANCE_HEADERS.branch]: "online",
      [PROVENANCE_HEADERS.dataClass]: "pii",
      "x-mcpshield-hour": "10",
    });
    expect(readRequestProvenance(ctx)).toEqual({ branch: "online", dataClass: "pii" });
    expect(Object.keys(readRequestProvenance(ctx) ?? {}).sort()).toEqual(["branch", "dataClass"]);
  });
});

describe("the deadlines of the two layers", () => {
  it("bounds one call below the loop's budget for a whole message", () => {
    // Two independent deadlines where the inner one is larger than the outer is a design smell:
    // a wedged audit sink would be noticed by the loop rather than by the composition, and the
    // call would still be in flight when the contact had already been handed to a person.
    // `maxRequestBudgetMs` makes the factory refuse to construct if this stops holding.
    expect(AGENT_CALL_BUDGET_MS).toBeLessThan(RUNTIME_DEFAULTS.messageDeadlineMs);
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
