import { PassThrough } from "node:stream";

import {
  InMemoryTransport,
  type AuthInfo,
  type JSONRPCMessage,
  type McpServer,
} from "@modelcontextprotocol/server";
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";

import type { RpcResponse } from "./types";

/**
 * The gate's MCP drivers. Both stay in process: the SDK's in-memory transport for structured
 * requests, and the stdio framing over in-memory streams for raw bytes. No child process, no
 * socket, no network.
 */

const INITIALIZE_PARAMS = {
  protocolVersion: "2025-11-25",
  capabilities: {},
  clientInfo: { name: "evorra-security-gate", version: "0.0.0" },
};

function toResponse(message: unknown): RpcResponse {
  if (typeof message !== "object" || message === null) {
    return { kind: "none" };
  }
  if ("error" in message) {
    const error: unknown = message.error;
    if (typeof error === "object" && error !== null) {
      const code: unknown = Reflect.get(error, "code");
      const text: unknown = Reflect.get(error, "message");
      return {
        kind: "error",
        code: typeof code === "number" ? code : 0,
        message: typeof text === "string" ? text : "",
      };
    }
  }
  if ("result" in message) {
    return { kind: "result", result: message.result };
  }
  return { kind: "none" };
}

function responseId(message: unknown): string | number | undefined {
  if (typeof message !== "object" || message === null || !("id" in message)) {
    return undefined;
  }
  const { id } = message;
  return typeof id === "string" || typeof id === "number" ? id : undefined;
}

export type McpClient = {
  request(
    method: string,
    params: Record<string, unknown>,
    authInfo?: AuthInfo,
  ): Promise<RpcResponse>;
  close(): Promise<void>;
};

export async function connectInMemory(server: McpServer): Promise<McpClient> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const pending = new Map<string | number, (message: JSONRPCMessage) => void>();
  clientSide.onmessage = (message) => {
    const id = responseId(message);
    if (id !== undefined && ("result" in message || "error" in message)) {
      pending.get(id)?.(message);
      pending.delete(id);
    }
  };
  await server.connect(serverSide);
  await clientSide.start();

  let nextId = 1;
  const request = async (
    method: string,
    params: Record<string, unknown>,
    authInfo?: AuthInfo,
  ): Promise<RpcResponse> => {
    const id = nextId;
    nextId += 1;
    const answer = new Promise<JSONRPCMessage>((resolve) => {
      pending.set(id, resolve);
    });
    await clientSide.send(
      { jsonrpc: "2.0", id, method, params },
      authInfo === undefined ? {} : { authInfo },
    );
    return toResponse(await answer);
  };

  await request("initialize", INITIALIZE_PARAMS);
  await clientSide.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  return { request, close: () => clientSide.close() };
}

const PING_ID = 900_001;
const LIST_ID = 900_002;

export type RawExchange = {
  readonly responses: readonly unknown[];
  readonly transportErrors: number;
  readonly ping: RpcResponse;
  readonly toolsList: RpcResponse;
};

/**
 * Writes the initialize handshake, then `lines` verbatim (newline-terminated), then a `ping` and
 * a `tools/list`, and collects every line the server writes back until both are answered.
 */
export async function exchangeRaw(
  server: McpServer,
  lines: readonly string[],
): Promise<RawExchange> {
  const input = new PassThrough();
  const output = new PassThrough();
  const transport = new StdioServerTransport(input, output);
  let transportErrors = 0;
  server.server.onerror = () => {
    transportErrors += 1;
  };

  const responses: unknown[] = [];
  const waiters = new Map<string | number, (message: unknown) => void>();
  let buffered = "";
  output.on("data", (chunk: Buffer) => {
    buffered += chunk.toString("utf8");
    for (let newline = buffered.indexOf("\n"); newline !== -1; newline = buffered.indexOf("\n")) {
      const line = buffered.slice(0, newline);
      buffered = buffered.slice(newline + 1);
      let message: unknown = line;
      try {
        message = JSON.parse(line) as unknown;
      } catch {
        // Kept as raw text: the server wrote something that is not JSON.
      }
      responses.push(message);
      const id = responseId(message);
      if (id !== undefined) {
        waiters.get(id)?.(message);
      }
    }
  });
  const answerTo = (id: number) =>
    new Promise<unknown>((resolve) => {
      waiters.set(id, resolve);
    });

  await server.connect(transport);
  const write = (text: string) => input.write(`${text}\n`);
  const initialized = answerTo(0);
  write(JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: INITIALIZE_PARAMS }));
  await initialized;
  write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
  for (const line of lines) {
    write(line);
  }
  const ping = answerTo(PING_ID);
  const toolsList = answerTo(LIST_ID);
  write(JSON.stringify({ jsonrpc: "2.0", id: PING_ID, method: "ping" }));
  write(JSON.stringify({ jsonrpc: "2.0", id: LIST_ID, method: "tools/list", params: {} }));
  const [pingAnswer, listAnswer] = await Promise.all([ping, toolsList]);
  await server.close();
  return {
    responses: responses.slice(1),
    transportErrors,
    ping: toResponse(pingAnswer),
    toolsList: toResponse(listAnswer),
  };
}
