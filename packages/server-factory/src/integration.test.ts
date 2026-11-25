import {
  buildAuthzSchemaV1,
  createPolicyEngine,
  type PolicyEngine,
  type ValidationBundle,
} from "@mcpshield/policy-engine";
import type { AuthInfo } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";

import { createPolicyEnforcedMcpServer, RESPONSE_TEXT, ServerFactoryError } from "./factory";
import { connectTestClient, type TestClient } from "./mcp-test-client";
import type {
  AuditEvent,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  ToolVocabulary,
  UpstreamToolExecutor,
} from "./types";

/**
 * Full stack: the real Cedar PDP, the north-star bundle exactly as policy-compiler renders it,
 * the factory, the SDK's in-memory transport and a fake upstream. Identity travels the real
 * path: client `authInfo` -> SDK `ctx.http.authInfo` -> `transportContext` -> resolver.
 */

// --- Fixture: north-star bundle (byte-identical to policy-compiler's output) ----------------

const NORTH_STAR_POLICIES = {
  "forbid-0001": `forbid (
  principal is Agent,
  action == Action::"invokeTool",
  resource is Tool
)
when {
  ["banking_secrecy"].contains(context.dataClass)
};`,
  "forbid-0002": `forbid (
  principal is Agent,
  action in [Action::"readData", Action::"writeData"],
  resource is DataResource
)
when {
  resource.dataClass == "banking_secrecy"
};`,
  "permit-0001": `permit (
  principal is Agent,
  action == Action::"invokeTool",
  resource == Tool::"credit-dossier-read"
)
when {
  principal.labels.contains("credit_officer") &&
  context has onBehalfOf &&
  context.onBehalfOf.branch == context.branch &&
  context.hour >= 9 &&
  context.hour < 18
};`,
};

/** The compiler's merged spec: an argument is required only if every tool requires it. */
const BUNDLE: ValidationBundle = {
  policies: NORTH_STAR_POLICIES,
  schema: buildAuthzSchemaV1({
    clientId: { type: "string" },
    amount: { type: "long" },
    currency: { type: "string" },
    recipients: { type: "set<string>" },
  }),
};

const VOCABULARY: ToolVocabulary = {
  "credit-dossier-read": {
    description: "Read a client's credit dossier",
    server: "core-banking",
    sensitivity: "high",
    arguments: { clientId: { type: "string", required: true } },
  },
  "transfer-funds": {
    server: "payments",
    sensitivity: "critical",
    arguments: {
      amount: { type: "long" },
      currency: { type: "string" },
      recipients: { type: "set<string>" },
    },
  },
};

// --- Directory and resolver ----------------------------------------------------------------

const AGENT_LABELS: Readonly<Record<string, readonly string[]>> = {
  "credit-bot": ["credit_officer"],
  "support-bot": ["support"],
};

const USERS: Readonly<Record<string, { roles: readonly string[]; branch: string }>> = {
  aigerim: { roles: ["credit_officer"], branch: "almaty" },
  daniyar: { roles: ["teller"], branch: "astana" },
};

const transportContextSchema = z.object({
  http: z.object({
    authInfo: z.object({
      clientId: z.string(),
      extra: z.object({
        user: z.string(),
        branch: z.string(),
        hour: z.int(),
        dataClass: z.enum(["public", "internal", "pii", "banking_secrecy"]),
      }),
    }),
  }),
});

/** A resolver as an integrator would write it: parse the transport context, look up the directory. */
const principalResolver: PrincipalResolver = {
  resolve: ({ transportContext }) => {
    const { clientId, extra } = transportContextSchema.parse(transportContext).http.authInfo;
    const labels = AGENT_LABELS[clientId];
    const user = USERS[extra.user];
    if (labels === undefined || user === undefined) {
      return Promise.reject(new Error("unknown principal"));
    }
    return Promise.resolve({
      agent: { id: clientId, labels },
      user: { id: extra.user, roles: user.roles, branch: user.branch },
      requestContext: { branch: extra.branch, hour: extra.hour, dataClass: extra.dataClass },
    });
  },
};

type Caller = {
  readonly agent?: string;
  readonly user?: string;
  readonly branch?: string;
  readonly hour?: number;
  readonly dataClass?: string;
};

function auth(caller: Caller = {}): AuthInfo {
  return {
    token: "test-token",
    clientId: caller.agent ?? "credit-bot",
    scopes: [],
    extra: {
      user: caller.user ?? "aigerim",
      branch: caller.branch ?? "almaty",
      hour: caller.hour ?? 10,
      dataClass: caller.dataClass ?? "pii",
    },
  };
}

// --- Harness -------------------------------------------------------------------------------

const engine: PolicyEngine = await createPolicyEngine();

const DENIED_RESULT = { content: [{ type: "text", text: RESPONSE_TEXT.denied }], isError: true };
const DOSSIER = { content: [{ type: "text", text: "dossier of c-001" }] };

const clients: TestClient[] = [];

afterEach(async () => {
  await Promise.all(clients.splice(0).map((client) => client.close()));
});

async function stack() {
  const upstreamCalls: Parameters<UpstreamToolExecutor["execute"]>[0][] = [];
  const events: AuditEvent[] = [];
  const config: PolicyEnforcedServerConfig = {
    bundle: BUNDLE,
    vocabulary: VOCABULARY,
    pdp: engine,
    upstream: {
      execute: (input) => {
        upstreamCalls.push(input);
        return Promise.resolve({
          kind: "ok",
          content: [{ type: "text", text: `dossier of ${String(input.arguments["clientId"])}` }],
        });
      },
    },
    principalResolver,
    audit: {
      record: (event) => {
        events.push(event);
        return Promise.resolve();
      },
    },
    serverName: "evorra-core-banking",
    serverVersion: "0.1.0",
  };
  const client = await connectTestClient(createPolicyEnforcedMcpServer(config));
  clients.push(client);
  return { client, upstreamCalls, events };
}

function authorizeEvents(events: readonly AuditEvent[]) {
  return events
    .filter((event) => event.kind === "authorize")
    .map(({ decision, reasons }) => ({ decision, reasons }));
}

// --- Tests ---------------------------------------------------------------------------------

describe("north star: policy -> Cedar bundle -> enforcing MCP server", () => {
  it("credit officer, own branch, business hours: allow, upstream called", async () => {
    const { client, upstreamCalls, events } = await stack();
    expect(await client.callTool("credit-dossier-read", { clientId: "c-001" }, auth())).toEqual(
      DOSSIER,
    );
    expect(upstreamCalls.map((call) => ({ ...call.arguments }))).toEqual([{ clientId: "c-001" }]);
    expect(authorizeEvents(events)).toEqual([{ decision: "allow", reasons: ["permit-0001"] }]);
    expect(events.map((event) => event.kind)).toEqual(["authorize", "upstream_ok"]);
  });

  it("an agent without the credit_officer label: deny-by-default", async () => {
    const { client, upstreamCalls, events } = await stack();
    expect(
      await client.callTool(
        "credit-dossier-read",
        { clientId: "c-001" },
        auth({ agent: "support-bot" }),
      ),
    ).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(authorizeEvents(events)).toEqual([{ decision: "deny", reasons: [] }]);
  });

  it("banking secrecy in the context: forbid-0001 overrides the permit", async () => {
    const { client, upstreamCalls, events } = await stack();
    expect(
      await client.callTool(
        "credit-dossier-read",
        { clientId: "c-001" },
        auth({ dataClass: "banking_secrecy" }),
      ),
    ).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
    expect(authorizeEvents(events)).toEqual([{ decision: "deny", reasons: ["forbid-0001"] }]);
  });

  it("outside business hours ([9, 18)): deny", async () => {
    const { client, upstreamCalls } = await stack();
    expect(
      await client.callTool("credit-dossier-read", { clientId: "c-001" }, auth({ hour: 18 })),
    ).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
  });

  it("on behalf of a user from another branch: deny", async () => {
    const { client, upstreamCalls } = await stack();
    expect(
      await client.callTool(
        "credit-dossier-read",
        { clientId: "c-001" },
        auth({ user: "daniyar" }),
      ),
    ).toEqual(DENIED_RESULT);
    expect(upstreamCalls).toEqual([]);
  });

  it("tools/list shows exactly the tools that have a permit", async () => {
    const { client } = await stack();
    expect(await client.listToolNames(auth())).toEqual(["credit-dossier-read"]);
  });

  it("an unknown tool and a forbidden tool get the same answer", async () => {
    const { client, events } = await stack();
    const unknown = await client.callTool("core-banking-admin", { clientId: "c-001" }, auth());
    const forbidden = await client.callTool("transfer-funds", { amount: 10 }, auth());
    expect(JSON.stringify(unknown)).toBe(JSON.stringify(forbidden));
    expect(unknown).toEqual(DENIED_RESULT);
    expect(events.filter((event) => event.kind === "authorize").map((event) => event.code)).toEqual(
      ["unknown_tool", undefined],
    );
  });

  it("without transport identity: access check failed, nothing listed", async () => {
    const { client, upstreamCalls } = await stack();
    expect(await client.callTool("credit-dossier-read", { clientId: "c-001" })).toEqual({
      content: [{ type: "text", text: RESPONSE_TEXT.checkFailed }],
      isError: true,
    });
    expect(await client.listToolNames()).toEqual([]);
    expect(upstreamCalls).toEqual([]);
  });

  it("refuses to build a server from a bundle the real PDP rejects", () => {
    expect(() =>
      createPolicyEnforcedMcpServer({
        bundle: {
          ...BUNDLE,
          policies: {
            "permit-0001": `permit (principal, action, resource) when { principal.nope };`,
          },
        },
        vocabulary: VOCABULARY,
        pdp: engine,
        upstream: { execute: () => Promise.reject(new Error("unused")) },
        principalResolver,
        audit: { record: () => Promise.resolve() },
        serverName: "evorra-core-banking",
        serverVersion: "0.1.0",
      }),
    ).toThrow(new ServerFactoryError("bundle"));
  });
});
