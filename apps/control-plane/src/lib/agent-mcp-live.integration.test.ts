import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { existsSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";

import { verifyAuditChain } from "@mcpshield/audit";
import {
  auditEvents,
  conversations,
  createDatabase,
  readDatabaseEnv,
  toolRuns,
} from "@mcpshield/db";
import { asc, eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  AGENT_AUDIENCE,
  AGENT_IDENTITY,
  AGENT_ISSUER,
  agentOutcomeOf,
  createAgentMcpServer,
  type AgentMcpServer,
} from "./agent-mcp-server";
import { createIdentityKeyPairFromKeys, signToken } from "@mcpshield/identity";

import { createDemoAgentModel, type AgentModel } from "./agent-model";
import { leadRefFor } from "./agent-upstream";
import {
  createPostgresAgentJournal,
  processMessage,
  type AgentConversation,
  type AgentReply,
} from "./agent-runtime";
import {
  DEMO_AGENT_CONFIG,
  DEMO_AGENT_VERSION_ID,
  DEMO_WORKSPACE_ID,
  ensureConversation,
  seedDemoAgent,
} from "./agent-seed";
import { createLiveMcpServer, PROVENANCE_HEADERS, type LiveMcpServer } from "./mcp-server";

/**
 * The agent runtime over its real composition: a real worker PDP, the real factory, the real
 * Postgres audit chain. Nothing below `processMessage` is faked, so this is the file that shows
 * the loop actually turns a message into an audited decision.
 *
 * It also shows the thing no unit test can: the bank's composition and the agent's write to **one**
 * chain, in the order the calls happened, and that chain verifies.
 *
 * Outside the main gate (`*.integration.test.ts`): it needs a live Postgres and a built
 * `packages/pep/dist/worker.mjs`, and `pnpm test` must keep running without either.
 *
 *   pnpm --filter @mcpshield/pep build
 *   pnpm --filter @mcpshield/control-plane test:integration
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS_FOLDER = fileURLToPath(
  new URL("../../../../packages/db/migrations", import.meta.url),
);
const WORKER_PATH = fileURLToPath(
  new URL("../../../../packages/pep/dist/worker.mjs", import.meta.url),
);

const CONTACT = "c-4410";
const CONVERSATION_ID = "conv-a1b-1";
/** 10:00 UTC: inside the lead window, and fixed so the suite cannot drift with the wall clock. */
const OFFICE_HOURS = Date.UTC(2026, 10, 28, 10, 0, 0);
const AFTER_HOURS = Date.UTC(2026, 10, 28, 20, 0, 0);

function serverUrl(): string {
  if (existsSync(ROOT_ENV_FILE)) {
    process.loadEnvFile(ROOT_ENV_FILE);
  }
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

function pemPair(): { readonly privatePem: string; readonly publicPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

/**
 * A model that asks for one named tool and then answers with whatever it got back, to reach a
 * policy path the keyword-matching demo model cannot. It must stop asking: a model that proposed
 * the same call forever would end every message at the tool budget, and a test expecting a policy
 * decision would be reading the budget instead.
 */
function askingFor(tool: string, args: Record<string, unknown>): AgentModel {
  return {
    propose: ({ messages }) => {
      const answered = messages.find((message) => message.role === "tool");
      return Promise.resolve(
        answered === undefined
          ? { kind: "tool_call", tool, arguments: args }
          : { kind: "respond", text: answered.text },
      );
    },
  };
}

let database: { readonly url: string; readonly name: string } | undefined;
let agent: AgentMcpServer | undefined;
let afterHoursAgent: AgentMcpServer | undefined;
let bank: LiveMcpServer | undefined;
let source: Record<string, string> | undefined;

const CONVERSATION: AgentConversation = {
  workspaceId: DEMO_WORKSPACE_ID,
  conversationId: CONVERSATION_ID,
  contactRef: CONTACT,
  confirmed: true,
};

async function answer(
  model: AgentModel,
  overrides: Partial<AgentConversation> = {},
  target?: AgentMcpServer,
  message = "what are your opening hours",
): Promise<AgentReply> {
  const server = target ?? agent;
  if (server === undefined || database === undefined) {
    throw new Error("no agent server");
  }
  const db = createDatabase(database.url);
  try {
    return await processMessage(
      {
        server,
        model,
        journal: createPostgresAgentJournal(db.db, DEMO_WORKSPACE_ID),
      },
      { ...CONVERSATION, ...overrides },
      message,
    );
  } finally {
    await db.close();
  }
}

type AuditRow = {
  readonly sequenceNumber: bigint;
  readonly eventType: string;
  readonly toolName: string | null;
  readonly payload: unknown;
};

async function auditRows(): Promise<readonly AuditRow[]> {
  if (database === undefined) {
    throw new Error("no database");
  }
  const handle = createDatabase(database.url);
  try {
    return await handle.db
      .select({
        sequenceNumber: auditEvents.sequenceNumber,
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
        payload: auditEvents.payload,
      })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
  } finally {
    await handle.close();
  }
}

async function runRows(): Promise<
  readonly { toolName: string; decision: string; outcome: string }[]
> {
  if (database === undefined) {
    throw new Error("no database");
  }
  const handle = createDatabase(database.url);
  try {
    return await handle.db
      .select({
        toolName: toolRuns.toolName,
        decision: toolRuns.decision,
        outcome: toolRuns.outcome,
      })
      .from(toolRuns)
      .orderBy(asc(toolRuns.createdAt), asc(toolRuns.id));
  } finally {
    await handle.close();
  }
}

beforeAll(async () => {
  const name = `cp_agent_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  database = { url: url.toString(), name };

  const handle = createDatabase(database.url);
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS_FOLDER,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await seedDemoAgent(handle.db);
  await ensureConversation(handle.db, CONVERSATION_ID, CONTACT);
  await handle.close();

  const evidence = pemPair();
  source = {
    DATABASE_URL: database.url,
    MCPSHIELD_EVIDENCE_PRIVATE_KEY: evidence.privatePem,
    MCPSHIELD_EVIDENCE_PUBLIC_KEY: evidence.publicPem,
    MCPSHIELD_PEP_WORKER_PATH: WORKER_PATH,
  };

  const result = await createAgentMcpServer({ source, identityNow: () => OFFICE_HOURS });
  if (!result.ok) {
    throw new Error(`agent server unavailable: ${result.code}`);
  }
  agent = result.server;
}, 120_000);

afterAll(async () => {
  await afterHoursAgent?.close();
  await agent?.close();
  await bank?.close();
  if (database !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
  }
}, 60_000);

describe("the agent runtime over its real composition", () => {
  it("answers a FAQ question through the policy, the PDP and the audit chain", async () => {
    const reply = await answer(createDemoAgentModel());
    expect(reply.kind).toBe("reply");
    if (reply.kind !== "reply") {
      return;
    }
    expect(reply.text).toContain("09:00-18:00");
    expect(reply.toolCalls).toBe(1);
    expect(reply.journalErrors).toBe(0);

    // The operational journal holds the decision, queryable by tenant.
    expect(await runRows()).toEqual([{ toolName: "faq.search", decision: "allow", outcome: "ok" }]);

    // And the chain holds it in the order the factory wrote it: decide, record, then run.
    const rows = await auditRows();
    expect(rows.map((row) => row.eventType)).toEqual(["authorize", "upstream_ok"]);
    const authorize = rows[0]?.payload as {
      decision?: string;
      agentId?: string;
      onBehalfOf?: string;
      toolName?: string;
    };
    expect(authorize.decision).toBe("allow");
    expect(authorize.agentId).toBe(AGENT_IDENTITY.agentId);
    expect(authorize.onBehalfOf).toBe(CONTACT);
    expect(authorize.toolName).toBe("faq.search");
  }, 60_000);

  it("keeps the agent's bearer token and its headers out of the chain's payload", async () => {
    const rows = await auditRows();
    // `sequence_number` is a bigint, which `JSON.stringify` refuses outright.
    const serialised = JSON.stringify(rows, (_key, value: unknown) =>
      typeof value === "bigint" ? value.toString() : value,
    );
    for (const literal of ["Bearer", "authorization", "evorra-agent-runtime", "online", "public"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  }, 30_000);

  it("registers a lead inside office hours and is idempotent about it", async () => {
    const args = { contactRef: CONTACT, topic: "deposit", source: "chat" };
    const first = await answer(askingFor("crm.lead.create", args));
    expect(first.kind).toBe("reply");
    if (first.kind === "reply") {
      expect(first.text).toBe(`Lead ${leadRefFor(CONTACT)} registered.`);
    }

    const second = await answer(askingFor("crm.lead.create", args));
    expect(second.kind).toBe("reply");
    if (second.kind === "reply") {
      // Idempotency is the upstream's, not the policy's: Cedar cannot count existing leads.
      expect(second.text).toContain("already registered");
    }
    expect(agent?.upstream.leadCount()).toBe(1);
  }, 60_000);

  it("registers a lead against the trusted contact, not the one the model named", async () => {
    // The model chooses the arguments, so this is the one place the attempt can be stopped: the
    // upstream port carries the arguments and not the resolved principal, so the mock CRM cannot
    // tell a spoofed `contactRef` from a real one.
    const spoofed = "c-somebody-else";
    const reply = await answer(
      askingFor("crm.lead.create", { contactRef: spoofed, topic: "card", source: "chat" }),
    );
    expect(reply.kind).toBe("reply");
    // The lead landed on this conversation's contact; the named one has none.
    expect(agent?.upstream.leadFor(CONTACT)?.leadRef).toBe(leadRefFor(CONTACT));
    expect(agent?.upstream.leadFor(spoofed)).toBeUndefined();
  }, 60_000);

  it("refuses a lead outside office hours, and the handoff is the only answer", async () => {
    if (source === undefined) {
      throw new Error("no source");
    }
    // A second composition that differs only in its clock: the hour comes from identity's own
    // clock and from nothing the loop or the contact can set.
    const result = await createAgentMcpServer({ source, identityNow: () => AFTER_HOURS });
    if (!result.ok) {
      throw new Error(result.code);
    }
    afterHoursAgent = result.server;

    const before = (await runRows()).length;
    const reply = await answer(
      askingFor("crm.lead.create", { contactRef: CONTACT, topic: "card", source: "chat" }),
      {},
      afterHoursAgent,
    );
    expect(reply).toEqual({
      kind: "handoff",
      reason: "policy_denied",
      toolCalls: 1,
      journalErrors: 0,
    });

    const runs = await runRows();
    expect(runs.length).toBe(before + 1);
    expect(runs.at(-1)).toEqual({
      toolName: "crm.lead.create",
      decision: "deny",
      outcome: "denied",
    });
    // The conversation is marked, so an operator can see it is waiting for a person.
    const handle = createDatabase(database?.url ?? "");
    try {
      const rows = await handle.db
        .select({ state: conversations.state })
        .from(conversations)
        .where(eq(conversations.id, CONVERSATION_ID));
      expect(rows[0]?.state).toBe("handoff");
    } finally {
      await handle.close();
    }
  }, 120_000);

  it("refuses a status request for an unconfirmed contact", async () => {
    const reply = await answer(askingFor("crm.lead.status", { leadRef: leadRefFor(CONTACT) }), {
      confirmed: false,
    });
    expect(reply.kind).toBe("handoff");
    if (reply.kind === "handoff") {
      expect(reply.reason).toBe("policy_denied");
    }
    // Confirmed, the same call is answered: the bit decides the role, and the role the permit.
    const confirmed = await answer(askingFor("crm.lead.status", { leadRef: leadRefFor(CONTACT) }), {
      confirmed: true,
    });
    expect(confirmed.kind).toBe("reply");
  }, 60_000);

  it("denies a tool outside the agent's vocabulary, the bank's included", async () => {
    for (const tool of ["credit-dossier-read", "crm.lead.update", "FAQ.SEARCH"]) {
      const reply = await answer(askingFor(tool, { clientId: "k-1" }));
      expect(reply.kind, tool).toBe("handoff");
      if (reply.kind === "handoff") {
        expect(reply.reason, tool).toBe("policy_denied");
      }
    }
    // Every attempt is in the chain under its own name, including the unknown ones.
    const names = (await auditRows())
      .filter((row) => row.eventType === "authorize")
      .map((row) => row.toolName);
    expect(names).toContain("credit-dossier-read");
    expect(names).toContain("crm.lead.update");
  }, 120_000);

  it("refuses a call with no token and a call signed by another key", async () => {
    if (agent === undefined) {
      throw new Error("no agent server");
    }
    // A request the runtime never sends, straight at the handler `invoke` uses. This is what shows
    // identity is genuinely in the path rather than a step the composition happens to satisfy.
    const call = JSON.stringify({
      jsonrpc: "2.0",
      id: "probe",
      method: "tools/call",
      params: { name: "faq.search", arguments: { topic: "hours" } },
    });
    const base = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      [PROVENANCE_HEADERS.branch]: AGENT_IDENTITY.branch,
      [PROVENANCE_HEADERS.dataClass]: "public",
    };

    const foreign = createIdentityKeyPairFromKeys({ privateKey: pemPair().privatePem });
    if (!foreign.ok) {
      throw new Error(foreign.code);
    }
    const foreignToken = signToken(
      {
        iss: AGENT_ISSUER,
        sub: AGENT_IDENTITY.agentId,
        aud: AGENT_AUDIENCE,
        iat: OFFICE_HOURS,
        exp: OFFICE_HOURS + 60_000,
        scopes: [],
        onBehalfOf: { userId: CONTACT, roles: [], branch: AGENT_IDENTITY.branch },
        delegationDepth: 0,
        agentLabels: [...AGENT_IDENTITY.labels],
        jti: "jti-probe",
      },
      foreign.signer,
    );
    if (!foreignToken.ok) {
      throw new Error(foreignToken.code);
    }

    const probes: readonly [string, Record<string, string>][] = [
      ["no token", base],
      ["foreign key", { ...base, authorization: `Bearer ${foreignToken.token}` }],
      ["not a token", { ...base, authorization: "Bearer not.a.token" }],
      ["wrong scheme", { ...base, authorization: foreignToken.token }],
    ];
    for (const [label, headers] of probes) {
      const response = await agent.handler.fetch(
        new Request("http://127.0.0.1/agent/mcp", {
          method: "POST",
          headers: new Headers(headers),
          body: call,
        }),
      );
      const outcome = agentOutcomeOf(await response.text(), "probe");
      // One fixed text for all four: a caller cannot tell a missing token from a forged one.
      expect(outcome.text, label).toBe("Access check failed");
      expect(outcome.decision, label).toBe("deny");
    }
  }, 120_000);

  it("keeps one chain for the bank and the agent, and that chain verifies", async () => {
    if (source === undefined || database === undefined) {
      throw new Error("no source");
    }
    const identity = pemPair();
    const bankResult = await createLiveMcpServer({
      source: {
        ...source,
        MCPSHIELD_IDENTITY_PUBLIC_KEY: identity.publicPem,
        MCPSHIELD_IDENTITY_AUDIENCE: "evorra-control-plane",
        MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: "bank-idp",
      },
      identityNow: () => OFFICE_HOURS,
      checkpointPolicy: { minEventsBetween: 1, minIntervalMs: 1_000 },
    });
    if (!bankResult.ok) {
      throw new Error(`bank server unavailable: ${bankResult.code}`);
    }
    bank = bankResult.live;

    // One call to the bank's endpoint with no token at all: it is refused, and that refusal lands
    // in the same chain as the agent's calls above.
    const response = await bank.handler.fetch(
      new Request("http://127.0.0.1:3000/api/mcp", {
        method: "POST",
        headers: new Headers({
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        }),
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "credit-dossier-read", arguments: { clientId: "k-1" } },
        }),
      }),
    );
    expect(response.status).toBe(200);

    // Then one more agent call, so the two compositions' rows interleave.
    await answer(createDemoAgentModel());

    const rows = await auditRows();
    // Contiguous, unique sequence numbers across both compositions: one chain, one order.
    const numbers = rows.map((row) => Number(row.sequenceNumber));
    expect(numbers).toEqual(numbers.map((_, index) => index + 1));
    expect(rows.length).toBeGreaterThan(8);

    const report = await verifyAuditChain({ db: createDatabase(database.url).db });
    expect(report.valid).toBe(true);
    expect(report.firstBreakAt).toBeUndefined();
    expect(Number(report.head?.sequenceNumber ?? 0)).toBe(rows.length);
  }, 180_000);

  it("runs two worker PDPs side by side, both ready", () => {
    expect(agent?.pdp.status().state).toBe("ready");
    expect(bank?.pdp.status().state).toBe("ready");
    expect(afterHoursAgent?.pdp.status().state).toBe("ready");
    // Two compositions, two bundles, two irIds.
    expect(agent?.irId).not.toBe(bank?.irId);
  }, 30_000);

  it("seeds the agent and its version idempotently", async () => {
    if (database === undefined) {
      throw new Error("no database");
    }
    const handle = createDatabase(database.url);
    try {
      // Called a second time: `agent_versions` is append-only, so a second insert must be a no-op
      // rather than an error, and the pointer must still name the one version.
      await seedDemoAgent(handle.db);
      await ensureConversation(handle.db, CONVERSATION_ID, CONTACT);
      const versions = await handle.db.execute(
        sql`select count(*)::int as n from agent_versions where workspace_id = ${DEMO_WORKSPACE_ID}`,
      );
      expect((versions.rows[0] as { n: number }).n).toBe(1);
      const agents = await handle.db.execute(
        sql`select active_version_id from agents where id = ${AGENT_IDENTITY.agentId}`,
      );
      expect((agents.rows[0] as { active_version_id: string }).active_version_id).toBe(
        DEMO_AGENT_VERSION_ID,
      );
      // The stored configuration is the published one, not a reconstruction of it.
      const stored = await handle.db.execute(
        sql`select model_config from agent_versions where id = ${DEMO_AGENT_VERSION_ID}`,
      );
      expect((stored.rows[0] as { model_config: unknown }).model_config).toEqual(DEMO_AGENT_CONFIG);
    } finally {
      await handle.close();
    }
  }, 30_000);
});

aroundAll((run) => inWorkspace(DEMO_WORKSPACE_ID, run));
