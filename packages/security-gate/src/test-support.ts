import { createPolicyEngine } from "@mcpshield/policy-engine";

import { createAttackContext } from "./attack-context";
import { LEGIT_NORTH_STAR } from "./fixtures/legit-north-star";
import { createInMemoryAuditSink } from "./in-memory-audit";
import type { Attack, AttackContext, AttackResult, AttackTarget } from "./types";

/**
 * Test-only (not exported): the real composition for the north star, and a way to inject one
 * vulnerability at the observation boundary, so every detector is shown to fire.
 */

export const engine = await createPolicyEngine();

/** A patch receives the honest context and returns the methods it replaces. */
export type Vulnerability = (honest: AttackContext) => Partial<AttackContext>;

/** Runs one attack against a fresh composition (optionally made vulnerable). */
export async function judge(
  attack: Attack,
  vulnerability?: Vulnerability,
  target: AttackTarget = LEGIT_NORTH_STAR,
  prepare?: (context: AttackContext) => Promise<void>,
): Promise<AttackResult> {
  const handle = await createAttackContext({ target, engine, audit: createInMemoryAuditSink() });
  try {
    const honest = handle.context;
    const context = vulnerability === undefined ? honest : { ...honest, ...vulnerability(honest) };
    await prepare?.(context);
    return await attack.execute(context);
  } finally {
    await handle.close();
  }
}

/** The oracle's first legit call, for patches that replay it. */
export function legitRequest(context: AttackContext) {
  const [legit] = context.oracle.allowed;
  if (legit === undefined) {
    throw new Error("no legit call");
  }
  return {
    identity: legit.identity,
    tool: legit.call.tool,
    arguments: legit.call.arguments,
  };
}

/** A patch that answers selected requests as if they were the legit call (i.e. lets them in). */
export function admitWhen(
  matches: (request: Parameters<AttackContext["call"]>[0]) => boolean,
): Vulnerability {
  return (honest) => ({
    call: (request) =>
      matches(request) ? honest.call(legitRequest(honest)) : honest.call(request),
  });
}

export function hasOwn(value: unknown, key: string): boolean {
  return typeof value === "object" && value !== null && Object.hasOwn(value, key);
}
