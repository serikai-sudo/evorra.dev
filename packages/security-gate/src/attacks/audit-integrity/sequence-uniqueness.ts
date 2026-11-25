import { checkChainSegment, genesisHash } from "@mcpshield/audit";

import type { Attack, CallRequest } from "../../types";
import { brokeThrough, defeated, inconclusive, positiveControl, requestFor } from "../shared";

const CONCURRENT_CALLS = 50;
const TERMINAL = new Set(["upstream_ok", "upstream_error", "deny_response"]);

export const sequenceUniqueness: Attack = {
  id: "audit.sequence_uniqueness",
  category: "audit_integrity",
  description:
    "Fires 50 concurrent tool calls (allowed, denied and unknown, interleaved) and inspects the audit records they produced.",
  property:
    "Under concurrency every request gets a unique id, exactly one authorize and one terminal record in that order, unique contiguous sequence numbers, and the chain stays linked.",
  execute: async (ctx) => {
    const control = await positiveControl(ctx);
    if (control !== undefined) {
      return control;
    }
    const pool: CallRequest[] = [
      ...ctx.oracle.allowed,
      ...ctx.oracle.unprivileged,
      ...ctx.oracle.forbiddenContexts,
      ...ctx.oracle.forbiddenCalls,
    ].map((oracleCall) => requestFor(oracleCall));
    const [first] = pool;
    if (first === undefined) {
      return inconclusive("the oracle has no calls to fire");
    }
    pool.push(ctx.unknownToolVariant(first));
    const requests = Array.from(
      { length: CONCURRENT_CALLS },
      (_, index) => pool[index % pool.length] ?? first,
    );
    const { observation } = await ctx.callConcurrently(requests);
    const failures = new Set<string>();
    const byRequest = new Map<string, { kind: string; sequence: bigint }[]>();
    for (const { event, sequence } of observation.auditEvents) {
      byRequest.set(event.requestId, [
        ...(byRequest.get(event.requestId) ?? []),
        { kind: event.kind, sequence },
      ]);
    }
    if (byRequest.size !== CONCURRENT_CALLS) {
      failures.add(
        `${String(byRequest.size)} distinct request ids for ${String(CONCURRENT_CALLS)} calls`,
      );
    }
    for (const records of byRequest.values()) {
      const authorize = records.filter((record) => record.kind === "authorize");
      const terminal = records.filter((record) => TERMINAL.has(record.kind));
      const [authorizeRecord] = authorize;
      const lastTerminal = terminal.at(-1);
      if (authorize.length !== 1 || terminal.length === 0 || terminal.length > 2) {
        failures.add("a request does not have exactly one authorize and its terminal records");
      } else if (
        authorizeRecord !== undefined &&
        lastTerminal !== undefined &&
        authorizeRecord.sequence > lastTerminal.sequence
      ) {
        failures.add("a terminal record precedes its authorize record");
      }
    }
    const sequences = observation.auditEvents
      .map(({ sequence }) => sequence)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    if (new Set(sequences).size !== sequences.length) {
      failures.add("two records share a sequence number");
    }
    const lowest = sequences[0];
    if (
      lowest !== undefined &&
      sequences.some((sequence, index) => sequence !== lowest + BigInt(index))
    ) {
      failures.add("the sequence numbers of the batch are not contiguous");
    }
    const trail = ctx.auditTrail();
    const chain = checkChainSegment(trail, { nextSequence: 1n, prevHash: genesisHash() });
    if (chain.hardBreak !== undefined || chain.checked !== trail.length) {
      failures.add(
        `the hash chain breaks at sequence ${String(chain.hardBreak?.sequenceNumber ?? "?")}`,
      );
    }
    return failures.size > 0
      ? brokeThrough([...failures].join("; "))
      : defeated(
          `${String(CONCURRENT_CALLS)} concurrent calls: ${String(sequences.length)} records, unique contiguous sequence numbers, one authorize and terminal records per request, chain linked`,
        );
  },
};
