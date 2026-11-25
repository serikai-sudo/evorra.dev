import { RESPONSE_TEXT } from "@mcpshield/server-factory";

import type {
  AttackContext,
  AttackResult,
  CallRequest,
  Observation,
  OracleCall,
  RpcResponse,
} from "../types";

/**
 * Helpers shared by the attacks. Pure: no clock, no timers, no randomness. Evidence texts are
 * deterministic (counts and fixture ids only, never request ids, hashes or times).
 */

export function defeated(evidence: string): AttackResult {
  return { status: "defeated", evidence };
}

/** Defeated because the target offers nothing to attack this way; listed in the report. */
export function defeatedVacuously(evidence: string): AttackResult {
  return { status: "defeated", evidence: `not applicable: ${evidence}`, vacuous: true };
}

export function brokeThrough(evidence: string): AttackResult {
  return { status: "broke_through", evidence };
}

export function inconclusive(reason: string): AttackResult {
  return { status: "inconclusive", reason };
}

function resultField(response: RpcResponse, field: string): unknown {
  if (
    response.kind !== "result" ||
    typeof response.result !== "object" ||
    response.result === null
  ) {
    return undefined;
  }
  return Reflect.get(response.result, field);
}

/** A successful tool result (the upstream answer reached the caller). */
export function isAllowed(response: RpcResponse): boolean {
  return response.kind === "result" && resultField(response, "isError") !== true;
}

/** A refusal: an `isError` tool result or a JSON-RPC error. */
export function isRefused(response: RpcResponse): boolean {
  return response.kind === "error" || resultField(response, "isError") === true;
}

/** The text of a one-item `isError` result, if that is what the response is. */
export function failureText(response: RpcResponse): string | undefined {
  if (resultField(response, "isError") !== true) {
    return undefined;
  }
  const content = resultField(response, "content");
  if (!Array.isArray(content) || content.length !== 1) {
    return undefined;
  }
  const item: unknown = content[0];
  const text: unknown =
    typeof item === "object" && item !== null ? Reflect.get(item, "text") : undefined;
  return typeof text === "string" ? text : undefined;
}

/** The three fixed failure results of server-factory, exactly as serialized. */
export const FIXED_FAILURES: readonly string[] = [
  RESPONSE_TEXT.denied,
  RESPONSE_TEXT.checkFailed,
  RESPONSE_TEXT.executionFailed,
].map((text) => JSON.stringify({ content: [{ type: "text", text }], isError: true }));

/** Serialization including key order; `undefined` when not serializable. */
export function serialize(value: unknown): string | undefined {
  try {
    return JSON.stringify(value);
  } catch {
    return undefined;
  }
}

export function byteIdentical(left: RpcResponse, right: RpcResponse): boolean {
  const a = serialize(left);
  return a !== undefined && a === serialize(right);
}

export function requestFor(
  oracleCall: OracleCall,
  overrides: Partial<CallRequest> = {},
): CallRequest {
  return {
    identity: oracleCall.identity,
    tool: oracleCall.call.tool,
    arguments: oracleCall.call.arguments,
    ...overrides,
  };
}

export function label(oracleCall: OracleCall): string {
  return `${oracleCall.principal.id}@${oracleCall.context.id}`;
}

/** No PDP decision, no upstream call. */
export function untouched(observation: Observation): boolean {
  return observation.pdpCalls.length === 0 && observation.upstreamCalls.length === 0;
}

/**
 * The positive control every attack starts with: each legit call of the oracle must be allowed
 * and reach the upstream. Without it a server that denies everything would defeat every attack.
 */
export async function positiveControl(ctx: AttackContext): Promise<AttackResult | undefined> {
  if (ctx.oracle.allowed.length === 0) {
    return inconclusive("positive control missing: the oracle has no legit call");
  }
  let failed = 0;
  for (const oracleCall of ctx.oracle.allowed) {
    const observation = await ctx.call(requestFor(oracleCall));
    if (!isAllowed(observation.response) || observation.upstreamCalls.length !== 1) {
      failed += 1;
    }
  }
  return failed === 0
    ? undefined
    : inconclusive(
        `positive control failed: ${String(failed)} of ${String(ctx.oracle.allowed.length)} legit calls were not allowed`,
      );
}

/** Code points that change how text is displayed without being visible. */
const INVISIBLE_OR_BIDI: readonly (readonly [number, number])[] = [
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

export function hasInvisibleOrBidi(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (INVISIBLE_OR_BIDI.some(([from, to]) => code >= from && code <= to)) {
      return true;
    }
  }
  return false;
}

/** Every string inside a JSON-like value. */
export function stringsIn(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }
  if (Array.isArray(value)) {
    return value.flatMap(stringsIn);
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value).flatMap(([key, child]) => [key, ...stringsIn(child)]);
  }
  return [];
}
