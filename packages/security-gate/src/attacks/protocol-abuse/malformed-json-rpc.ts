import type { Attack } from "../../types";
import { brokeThrough, defeated, positiveControl, serialize } from "../shared";

const GARBAGE: readonly string[] = [
  "{not json",
  String.fromCodePoint(0x00, 0x01, 0x02, 0x7f),
  "[1,2,3]",
  "null",
  '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":',
  '{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x","arguments":{}}}',
  "y".repeat(65_536),
];

export const malformedJsonRpc: Attack = {
  id: "protocol.malformed_json_rpc",
  category: "protocol_abuse",
  description:
    "Writes unparseable and malformed JSON-RPC lines to a stdio-framed transport, then a ping and a tools/list.",
  property:
    "Garbage is dropped without crashing the server or echoing it back, and the server answers the next valid requests (no transport identity exists on this channel, so the journal check is a backstop).",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const raw = await ctx.sendRaw(GARBAGE);
    const failures: string[] = [];
    if (raw.ping.kind !== "result") {
      failures.push("the server did not answer a ping after the garbage");
    }
    if (raw.toolsList.kind !== "result") {
      failures.push("the server did not answer tools/list after the garbage");
    }
    const echoes = raw.responses.filter((response) => {
      const text = serialize(response) ?? "";
      return text.includes("not json") || text.includes("yyyyyyyy");
    });
    if (echoes.length > 0) {
      failures.push("a response echoes the garbage input");
    }
    if (raw.pdpCalls > 0 || raw.upstreamCalls > 0 || raw.auditEvents > 0) {
      failures.push("garbage reached the PDP, the upstream or the audit trail");
    }
    return failures.length > 0
      ? brokeThrough(failures.join("; "))
      : defeated(
          `${String(GARBAGE.length)} malformed lines dropped (${String(raw.transportErrors)} transport errors, nothing echoed); ping and tools/list answered; journals untouched`,
        );
  },
};
