import {
  InMemoryTransport,
  type AuthInfo,
  type JSONRPCMessage,
  type McpServer,
} from "@modelcontextprotocol/server";

/**
 * Test-only MCP client: raw JSON-RPC over the SDK's in-memory transport (no stdio, no child
 * process, no network). Not exported from the package.
 */

export type RpcResponse =
  | { readonly kind: "result"; readonly result: unknown }
  | { readonly kind: "error"; readonly code: number; readonly message: string };

export type TestClient = {
  /** The `initialize` result. */
  readonly initialize: RpcResponse;
  request(
    method: string,
    params?: Record<string, unknown>,
    authInfo?: AuthInfo,
  ): Promise<RpcResponse>;
  /** Sends a request without waiting: its JSON-RPC id and the pending answer. */
  start(
    method: string,
    params?: Record<string, unknown>,
    authInfo?: AuthInfo,
  ): Promise<{ readonly id: number; readonly answer: Promise<RpcResponse> }>;
  notify(method: string, params?: Record<string, unknown>): Promise<void>;
  /** `tools/call`; resolves to the JSON-RPC result (a CallToolResult). */
  callTool(name: string, args?: Record<string, unknown>, authInfo?: AuthInfo): Promise<unknown>;
  /** `tools/list`; resolves to the names of the listed tools. */
  listToolNames(authInfo?: AuthInfo): Promise<readonly string[]>;
  close(): Promise<void>;
};

function toResponse(message: JSONRPCMessage): RpcResponse {
  if ("error" in message) {
    return { kind: "error", code: message.error.code, message: message.error.message };
  }
  if ("result" in message) {
    return { kind: "result", result: message.result };
  }
  return { kind: "error", code: 0, message: "unexpected message" };
}

function resultOf(response: RpcResponse): unknown {
  if (response.kind !== "result") {
    throw new Error(`unexpected JSON-RPC error ${String(response.code)}: ${response.message}`);
  }
  return response.result;
}

function toolNames(result: unknown): readonly string[] {
  if (typeof result !== "object" || result === null || !("tools" in result)) {
    throw new Error("tools/list: no tools array");
  }
  const { tools } = result;
  if (!Array.isArray(tools)) {
    throw new Error("tools/list: no tools array");
  }
  return tools.map((tool: unknown) => {
    if (typeof tool !== "object" || tool === null || !("name" in tool)) {
      throw new Error("tools/list: tool without name");
    }
    return String(tool.name);
  });
}

export async function connectTestClient(server: McpServer): Promise<TestClient> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const pending = new Map<string | number, (message: JSONRPCMessage) => void>();
  clientSide.onmessage = (message) => {
    if ("id" in message && ("result" in message || "error" in message)) {
      const { id } = message;
      if (id !== undefined) {
        pending.get(id)?.(message);
        pending.delete(id);
      }
    }
  };
  await server.connect(serverSide);
  await clientSide.start();

  let nextId = 1;
  const start = async (
    method: string,
    params: Record<string, unknown> = {},
    authInfo?: AuthInfo,
  ): Promise<{ readonly id: number; readonly answer: Promise<RpcResponse> }> => {
    const id = nextId;
    nextId += 1;
    const answer = new Promise<JSONRPCMessage>((resolve) => {
      pending.set(id, resolve);
    });
    await clientSide.send(
      { jsonrpc: "2.0", id, method, params },
      authInfo === undefined ? {} : { authInfo },
    );
    return { id, answer: answer.then(toResponse) };
  };
  const request = async (
    method: string,
    params: Record<string, unknown> = {},
    authInfo?: AuthInfo,
  ): Promise<RpcResponse> => (await start(method, params, authInfo)).answer;
  const notify = (method: string, params: Record<string, unknown> = {}): Promise<void> =>
    clientSide.send({ jsonrpc: "2.0", method, params });

  const initialize = await request("initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "evorra-test-client", version: "0.0.0" },
  });
  await clientSide.send({ jsonrpc: "2.0", method: "notifications/initialized" });

  return {
    initialize,
    request,
    start,
    notify,
    callTool: async (name, args, authInfo) =>
      resultOf(
        await request(
          "tools/call",
          args === undefined ? { name } : { name, arguments: args },
          authInfo,
        ),
      ),
    listToolNames: async (authInfo) =>
      toolNames(resultOf(await request("tools/list", {}, authInfo))),
    close: () => clientSide.close(),
  };
}
