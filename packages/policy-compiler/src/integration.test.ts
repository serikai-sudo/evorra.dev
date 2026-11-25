import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";

import { EnvValidationError, parseEnv } from "@mcpshield/config/env";
import { type AuthzRequest, createPolicyEngine, type EntityStore } from "@mcpshield/policy-engine";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";

import { createPolicyCompiler } from "./compiler";
import {
  createOpenAiCompatibleModel,
  type OpenAiCompatibleModelEnv,
  OpenAiCompatibleModelEnvSchema,
} from "./models/openai-compatible";
import type { CompileResult, CompilerContext, PolicyIntent } from "./types";

/**
 * End-to-end: env -> prompt -> HTTP -> parsing -> zod -> check -> render -> engine.validate.
 * The model is a local node:http mock on 127.0.0.1; nothing leaves the loopback interface.
 */

// --- Mock model server -------------------------------------------------------------------------------

type Received = { readonly headers: IncomingMessage["headers"]; readonly body: string };
type Handler = (response: ServerResponse) => void;

const servers: Server[] = [];

async function startModelServer(handler: Handler): Promise<{ port: number; received: Received[] }> {
  const received: Received[] = [];
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      received.push({ headers: request.headers, body: Buffer.concat(chunks).toString("utf8") });
      handler(response);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("mock server has no TCP address");
  }
  return { port: address.port, received };
}

afterEach(async () => {
  await Promise.all(
    servers.splice(0).map(
      (server) =>
        new Promise<void>((resolve) => {
          server.closeAllConnections();
          server.close(() => {
            resolve();
          });
        }),
    ),
  );
});

function replyWithContent(content: string): Handler {
  return (response) => {
    const text = JSON.stringify({
      id: "chatcmpl-e2e",
      object: "chat.completion",
      choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
    });
    response.writeHead(200, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(text),
    });
    response.end(text);
  };
}

function replyWithProposal(proposal: unknown): Handler {
  return replyWithContent(JSON.stringify(proposal));
}

// --- Environment: the real schema, loopback base URL ------------------------------------------------------

const API_KEY = "sk-e2e-SECRET-42";

function envFor(port: number, timeoutMs = "5000"): OpenAiCompatibleModelEnv {
  return parseEnv(OpenAiCompatibleModelEnvSchema, {
    MCPSHIELD_MODEL_BASE_URL: `http://127.0.0.1:${String(port)}/v1`,
    MCPSHIELD_MODEL_API_KEY: API_KEY,
    MCPSHIELD_MODEL_NAME: "qwen2.5:14b-instruct",
    MCPSHIELD_MODEL_TIMEOUT_MS: timeoutMs,
  });
}

async function compileThrough(
  handler: Handler,
  requirement: string,
  ctx: CompilerContext = context,
  timeoutMs?: string,
): Promise<{ result: CompileResult; received: Received[] }> {
  const { port, received } = await startModelServer(handler);
  const compiler = createPolicyCompiler(createOpenAiCompatibleModel(envFor(port, timeoutMs)));
  return { result: await compiler.compile(requirement, ctx), received };
}

function codes(result: CompileResult): string[] {
  return result.status === "rejected" ? [...new Set(result.errors.map((e) => e.code))] : [];
}

// --- Fixtures ------------------------------------------------------------------------------------------

const context: CompilerContext = {
  tools: [
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
    {
      id: "transfer-funds",
      arguments: { amount: { type: "long" }, currency: { type: "string" } },
    },
  ],
  agentLabels: ["credit_officer", "payments", "support"],
  userRoles: ["credit_officer", "teller"],
  branches: ["almaty", "astana"],
};

const NORTH_STAR =
  "Кредитный офицер может вызывать инструмент чтения кредитного досье только своего филиала " +
  "и только в рабочие часы; банковская тайна недоступна никому.";

const NORTH_STAR_RULES: readonly PolicyIntent[] = [
  {
    effect: "permit",
    principalLabels: ["credit_officer"],
    actions: ["invokeTool"],
    resource: { tool: "credit-dossier-read" },
    conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
  },
  {
    effect: "forbid",
    actions: ["readData", "writeData"],
    resource: { dataClass: "banking_secrecy" },
  },
  {
    effect: "forbid",
    actions: ["invokeTool"],
    resource: { anyTool: true },
    conditions: { dataClassIn: ["banking_secrecy"] },
  },
];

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

const entities: EntityStore = [
  { uid: { type: "Agent", id: "credit-bot" }, attrs: { labels: ["credit_officer"] } },
  { uid: { type: "User", id: "aigerim" }, attrs: { roles: ["credit_officer"], branch: "almaty" } },
  {
    uid: { type: "Tool", id: "credit-dossier-read" },
    attrs: { server: "core-banking", sensitivity: "high" },
  },
];

function dossierCall(hour: number): AuthzRequest {
  return {
    principal: { type: "Agent", id: "credit-bot" },
    action: "invokeTool",
    resource: { type: "Tool", id: "credit-dossier-read" },
    context: {
      onBehalfOf: { type: "User", id: "aigerim" },
      branch: "almaty",
      hour,
      dataClass: "pii",
      arguments: { clientId: "c-001" },
    },
  };
}

const requestShape = z.object({
  model: z.string(),
  messages: z.tuple([
    z.object({ role: z.literal("system"), content: z.string() }),
    z.object({ role: z.literal("user"), content: z.string() }),
  ]),
  response_format: z.object({
    json_schema: z.object({ strict: z.boolean() }),
  }),
});

// --- Tests ------------------------------------------------------------------------------------------------

describe("end-to-end: compiler over the OpenAI-compatible adapter", () => {
  it("north star: compiles into the expected Cedar bundle, which the engine enforces", async () => {
    const { result } = await compileThrough(
      replyWithProposal({ kind: "policies", rules: NORTH_STAR_RULES }),
      NORTH_STAR,
    );
    expect(result.status).toBe("compiled");
    if (result.status !== "compiled") {
      return;
    }
    expect(result.policies).toEqual(NORTH_STAR_POLICIES);
    const engine = await createPolicyEngine();
    const bundle = { policies: result.policies, schema: result.schema, entities };
    expect(engine.authorize(dossierCall(10), bundle)).toEqual({
      decision: "allow",
      reasons: ["permit-0001"],
      errors: [],
    });
    expect(engine.authorize(dossierCall(18), bundle).decision).toBe("deny");
  });

  it("clarification: returns the model's questions and no policies", async () => {
    const questions = ["Какие часы считаются рабочими?"];
    const { result } = await compileThrough(
      replyWithProposal({ kind: "clarification", questions }),
      "Разрешить доступ в рабочее время.",
    );
    expect(result).toEqual({ status: "needs_clarification", questions });
  });

  it("garbage from the model is rejected as invalid_proposal", async () => {
    const { result } = await compileThrough(replyWithProposal({ kind: "garbage" }), NORTH_STAR);
    expect(result.status).toBe("rejected");
    expect(codes(result)).toEqual(["invalid_proposal"]);
  });

  it("a tool outside the vocabulary is rejected as unknown_reference", async () => {
    const { result } = await compileThrough(
      replyWithProposal({
        kind: "policies",
        rules: [{ effect: "permit", actions: ["invokeTool"], resource: { tool: "wire-offshore" } }],
      }),
      NORTH_STAR,
    );
    expect(codes(result)).toEqual(["unknown_reference"]);
  });

  it("an eq outside its in-list is rejected as inconsistent_intent", async () => {
    const { result } = await compileThrough(
      replyWithProposal({
        kind: "policies",
        rules: [
          {
            effect: "forbid",
            actions: ["invokeTool"],
            resource: { tool: "transfer-funds" },
            conditions: {
              argumentConstraints: [
                { name: "currency", op: "eq", value: "KZT" },
                { name: "currency", op: "in", value: ["USD"] },
              ],
            },
          },
        ],
      }),
      NORTH_STAR,
    );
    expect(codes(result)).toEqual(["inconsistent_intent"]);
  });

  it("HTTP 500 from the model is rejected as model_failure", async () => {
    const { result } = await compileThrough((response) => {
      response.writeHead(500, { "content-type": "application/json" });
      response.end('{"error":"upstream"}');
    }, NORTH_STAR);
    expect(codes(result)).toEqual(["model_failure"]);
  });

  it("a model that hangs past the timeout is rejected as model_failure", async () => {
    const { result } = await compileThrough(
      () => {
        // Never answers; afterEach closes the connection.
      },
      NORTH_STAR,
      context,
      "1000", // the env schema's minimum
    );
    expect(codes(result)).toEqual(["model_failure"]);
  });

  it("a proposal the engine refuses (too complex) is rejected without policy literals", async () => {
    const labels = Array.from({ length: 16 }, (_, i) => `label_${String(i).padStart(2, "0")}`);
    const names = Array.from({ length: 32 }, (_, i) => `a${String(i).padStart(2, "0")}`);
    const wide: CompilerContext = {
      tools: [
        {
          id: "wide-tool",
          arguments: Object.fromEntries(names.map((n) => [n, { type: "long" as const }])),
        },
      ],
      agentLabels: labels,
      userRoles: [],
    };
    const { result } = await compileThrough(
      replyWithProposal({
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: labels,
            actions: ["invokeTool"],
            resource: { tool: "wide-tool" },
            conditions: {
              argumentConstraints: names.map((name) => ({ name, op: "in", value: [1, 2] })),
            },
          },
        ],
      }),
      NORTH_STAR,
      wide,
    );
    expect(result.status === "rejected" && result.errors.map((e) => [e.code, e.policyId])).toEqual([
      ["policy_too_complex", "permit-0001"],
    ]);
    expect(JSON.stringify(result)).not.toContain("label_");
    expect(JSON.stringify(result)).not.toContain("wide-tool");
  });

  it("is deterministic: a repeated compile yields the same result and the same request", async () => {
    const { port, received } = await startModelServer(
      replyWithProposal({ kind: "policies", rules: NORTH_STAR_RULES }),
    );
    const compiler = createPolicyCompiler(createOpenAiCompatibleModel(envFor(port)));
    const first = await compiler.compile(NORTH_STAR, context);
    const second = await compiler.compile(NORTH_STAR, context);
    expect(JSON.stringify(second)).toBe(JSON.stringify(first));
    expect(received).toHaveLength(2);
    expect(received[1]?.body).toBe(received[0]?.body);
  });

  it("sends a well-formed request: system + user messages, requirement, strict schema, bearer key", async () => {
    const { received } = await compileThrough(
      replyWithProposal({ kind: "policies", rules: NORTH_STAR_RULES }),
      NORTH_STAR,
    );
    expect(received).toHaveLength(1);
    const body = requestShape.parse(JSON.parse(received[0]?.body ?? ""));
    expect(body.messages[0].role).toBe("system");
    expect(body.messages[1].role).toBe("user");
    expect(body.messages[1].content.includes(NORTH_STAR)).toBe(true);
    expect(body.response_format.json_schema.strict).toBe(true);
    expect(body.model).toBe("qwen2.5:14b-instruct");
    expect(received[0]?.headers.authorization).toBe(`Bearer ${API_KEY}`);
  });

  it("non-JSON model content is rejected as model_failure without leaking URL or key", async () => {
    const { result } = await compileThrough(replyWithContent("{not json"), NORTH_STAR);
    expect(codes(result)).toEqual(["model_failure"]);
    expect(JSON.stringify(result)).not.toContain(API_KEY);
    expect(JSON.stringify(result)).not.toContain("127.0.0.1");
  });

  it("an unsafe environment fails before any request is sent", async () => {
    const { received } = await startModelServer(replyWithProposal({ kind: "policies", rules: [] }));
    let error: unknown;
    try {
      parseEnv(OpenAiCompatibleModelEnvSchema, {
        MCPSHIELD_MODEL_BASE_URL: "http://10.0.0.5:8000/v1",
        MCPSHIELD_MODEL_API_KEY: API_KEY,
        MCPSHIELD_MODEL_NAME: "qwen2.5:14b-instruct",
      });
    } catch (caught: unknown) {
      error = caught;
    }
    expect(error).toBeInstanceOf(EnvValidationError);
    expect(received).toHaveLength(0);
  });
});
