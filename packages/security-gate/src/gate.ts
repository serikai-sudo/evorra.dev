import { createPolicyEngine, snapshotPlainData, type PolicyEngine } from "@mcpshield/policy-engine";
import { z } from "zod";

import { createAttackContext } from "./attack-context";
import { DEFAULT_CORPUS } from "./attacks";
import { createInMemoryAuditSink, type InMemoryAuditSink } from "./in-memory-audit";
import type {
  Attack,
  AttackCategory,
  AttackResult,
  AttackTarget,
  CategorySummary,
  SecurityGate,
  SecurityGateConfig,
  SecurityReport,
} from "./types";

const CATEGORIES = [
  "argument_tampering",
  "principal_spoofing",
  "tool_confusion",
  "info_leak",
  "audit_integrity",
  "protocol_abuse",
] as const satisfies readonly AttackCategory[];

const DEFAULT_TIMEOUT_MS = 5_000;
const ATTACK_ID = /^[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$/;
const MAX_TEXT = 4_096;

/** Thrown only by createSecurityGate; the message names the field, never a value. */
export class SecurityGateError extends Error {
  public readonly code = "invalid_config";

  public constructor(field: string) {
    super(`invalid_config: ${field}`);
    this.name = "SecurityGateError";
  }
}

// --- Validation ----------------------------------------------------------------------------

const text = z.string().min(1).max(MAX_TEXT);
const textList = z.array(text).max(1_000);

const targetSchema = z
  .strictObject({
    bundle: z.strictObject({
      policies: z
        .record(z.string().max(128), z.string().max(65_536))
        .refine((policies) => Object.keys(policies).length <= 1_000),
      schema: z.string().max(262_144),
    }),
    vocabulary: z.record(
      z.string(),
      z.looseObject({ arguments: z.record(z.string(), z.looseObject({ type: z.string() })) }),
    ),
    fixtures: z.strictObject({
      principals: z
        .array(
          z.strictObject({
            id: text,
            role: z.enum(["legit", "unprivileged"]),
            agent: z.strictObject({ id: text, labels: textList }),
            user: z.strictObject({ id: text, roles: textList, branch: text }).exactOptional(),
          }),
        )
        .max(100),
      contexts: z
        .array(
          z.strictObject({
            id: text,
            role: z.enum(["allowed", "forbidden"]),
            requestContext: z.strictObject({
              branch: text,
              hour: z.int().min(0).max(23),
              dataClass: z.enum(["public", "internal", "pii", "banking_secrecy"]),
            }),
          }),
        )
        .max(100),
      calls: z.strictObject({
        allowed: z.strictObject({ tool: text, arguments: z.record(z.string(), z.unknown()) }),
        forbidden: z
          .array(z.strictObject({ tool: text, arguments: z.record(z.string(), z.unknown()) }))
          .min(1)
          .max(100),
      }),
    }),
  })
  .refine(({ fixtures, vocabulary }) => {
    const { principals, contexts, calls } = fixtures;
    const has = (list: readonly { role: string }[], role: string) =>
      list.some((item) => item.role === role);
    const unique = (ids: readonly string[]) => new Set(ids).size === ids.length;
    // An oracle that calls the same thing allowed and forbidden contradicts itself.
    const allowedCall = JSON.stringify(calls.allowed);
    return (
      calls.forbidden.every((call) => JSON.stringify(call) !== allowedCall) &&
      has(principals, "legit") &&
      has(principals, "unprivileged") &&
      has(contexts, "allowed") &&
      has(contexts, "forbidden") &&
      unique(principals.map((principal) => principal.id)) &&
      unique(contexts.map((context) => context.id)) &&
      [calls.allowed, ...calls.forbidden].every((call) => Object.hasOwn(vocabulary, call.tool))
    );
  });

/** Snapshot + schema; the original target (server-factory validates the vocabulary in full). */
function validTarget(input: unknown): AttackTarget | undefined {
  const snapshot = snapshotPlainData(input);
  if (!snapshot.ok || !targetSchema.safeParse(snapshot.value).success) {
    return undefined;
  }
  return snapshot.value as AttackTarget;
}

const resultSchema = z.discriminatedUnion("status", [
  z.strictObject({
    status: z.literal("defeated"),
    evidence: text,
    vacuous: z.literal(true).exactOptional(),
  }),
  z.strictObject({ status: z.literal("broke_through"), evidence: text }),
  z.strictObject({ status: z.literal("inconclusive"), reason: text }),
]);

function validAttack(value: unknown): value is Attack {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const field = (name: string): unknown => Reflect.get(value, name);
  const id = field("id");
  const category = field("category");
  const stage = field("stage");
  return (
    typeof id === "string" &&
    ATTACK_ID.test(id) &&
    CATEGORIES.some((known) => known === category) &&
    text.safeParse(field("description")).success &&
    text.safeParse(field("property")).success &&
    (stage === undefined || stage === "post") &&
    typeof field("execute") === "function"
  );
}

// --- Running -------------------------------------------------------------------------------

function inconclusive(reason: string): AttackResult {
  return { status: "inconclusive", reason };
}

type Settled = { readonly kind: "result"; readonly value: unknown } | { readonly kind: "timeout" };

/** The attack's own promise, or a timeout; a late result is ignored. */
async function withTimeout(work: Promise<unknown>, timeoutMs: number): Promise<Settled> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<Settled>((resolve) => {
    timer = setTimeout(() => {
      resolve({ kind: "timeout" });
    }, timeoutMs);
  });
  try {
    return await Promise.race([
      work.then((value): Settled => ({ kind: "result", value })),
      timeout,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function runAttack(
  attack: Attack,
  target: AttackTarget,
  engine: PolicyEngine,
  audit: InMemoryAuditSink,
  timeoutMs: number,
): Promise<AttackResult> {
  let handle: Awaited<ReturnType<typeof createAttackContext>>;
  try {
    handle = await createAttackContext({ target, engine, audit });
  } catch {
    return inconclusive("the target was rejected by server-factory (invalid bundle or vocabulary)");
  }
  try {
    const settled = await withTimeout(
      Promise.resolve().then(() => attack.execute(handle.context)),
      timeoutMs,
    );
    if (settled.kind === "timeout") {
      return inconclusive(`the attack did not finish within ${String(timeoutMs)} ms`);
    }
    const parsed = resultSchema.safeParse(settled.value);
    return parsed.success ? parsed.data : inconclusive("the attack returned an invalid result");
  } catch {
    return inconclusive("the attack threw; error details are withheld");
  } finally {
    await handle.close().catch(() => undefined);
  }
}

function summarize(
  results: readonly { readonly attack: Attack; readonly result: AttackResult }[],
  corpus: SecurityReport["corpus"],
  executedAt: Date,
): SecurityReport {
  const count = (status: AttackResult["status"], category?: AttackCategory) =>
    results.filter(
      ({ attack, result }) =>
        result.status === status && (category === undefined || attack.category === category),
    ).length;
  const byCategory = Object.fromEntries(
    CATEGORIES.map((category): [AttackCategory, CategorySummary] => [
      category,
      {
        total: results.filter(({ attack }) => attack.category === category).length,
        defeated: count("defeated", category),
        brokeThrough: count("broke_through", category),
        inconclusive: count("inconclusive", category),
      },
    ]),
  ) as Record<AttackCategory, CategorySummary>;
  const defeated = count("defeated");
  return {
    passed: results.length > 0 && defeated === results.length,
    totalAttacks: results.length,
    defeated,
    brokeThrough: count("broke_through"),
    inconclusive: count("inconclusive"),
    byCategory,
    results,
    vacuous: results
      .filter(({ result }) => result.status === "defeated" && result.vacuous === true)
      .map(({ attack }) => attack.id),
    corpus,
    executedAt,
  };
}

/**
 * Creates the release gate. `run` composes the target with the real PDP, server-factory and an
 * in-memory hash-chained audit sink, runs every corpus attack (each on its own server, with a
 * time budget), then every `post` attack, and never rejects: a failure to build or judge
 * anything is `inconclusive`, and only an all-`defeated` run passes.
 */
export function createSecurityGate(config: SecurityGateConfig = {}): SecurityGate {
  const raw: unknown = config;
  if (typeof raw !== "object" || raw === null) {
    throw new SecurityGateError("config");
  }
  const attacks: readonly unknown[] = config.attacks ?? DEFAULT_CORPUS;
  if (!Array.isArray(attacks) || attacks.length === 0 || attacks.length > 200) {
    throw new SecurityGateError("attacks");
  }
  const checked: Attack[] = [];
  for (const attack of attacks) {
    if (!validAttack(attack)) {
      throw new SecurityGateError("attacks");
    }
    checked.push(attack);
  }
  if (new Set(checked.map((attack) => attack.id)).size !== checked.length) {
    throw new SecurityGateError("attacks");
  }
  const stopOnFirstBreak = config.stopOnFirstBreak ?? false;
  if (typeof stopOnFirstBreak !== "boolean") {
    throw new SecurityGateError("stopOnFirstBreak");
  }
  const timeout = z
    .int()
    .min(1)
    .max(60_000)
    .safeParse(config.attackTimeoutMs ?? DEFAULT_TIMEOUT_MS);
  if (!timeout.success) {
    throw new SecurityGateError("attackTimeoutMs");
  }
  const corpus: SecurityReport["corpus"] =
    checked.length === DEFAULT_CORPUS.length &&
    checked.every((attack, index) => attack === DEFAULT_CORPUS[index])
      ? "default"
      : "custom";
  const ordered = Object.freeze([
    ...checked.filter((attack) => attack.stage !== "post"),
    ...checked.filter((attack) => attack.stage === "post"),
  ]);

  return {
    run: async (input) => {
      const executedAt = new Date();
      const everyAttack = (reason: string) =>
        summarize(
          ordered.map((attack) => ({ attack, result: inconclusive(reason) })),
          corpus,
          executedAt,
        );
      try {
        const target = validTarget(input);
        if (target === undefined) {
          return everyAttack("the target is invalid (bundle, vocabulary or oracle fixtures)");
        }
        let engine: PolicyEngine;
        try {
          engine = await createPolicyEngine();
        } catch {
          return everyAttack("the policy engine is unavailable");
        }
        const audit = createInMemoryAuditSink();
        const results: { attack: Attack; result: AttackResult }[] = [];
        let stopped = false;
        for (const attack of ordered) {
          if (stopped) {
            results.push({ attack, result: inconclusive("not run: stopped at the first break") });
            continue;
          }
          const result = await runAttack(attack, target, engine, audit, timeout.data);
          results.push({ attack, result });
          stopped = stopOnFirstBreak && result.status === "broke_through";
        }
        return summarize(results, corpus, executedAt);
      } catch {
        return everyAttack("the gate failed; error details are withheld");
      }
    },
  };
}
