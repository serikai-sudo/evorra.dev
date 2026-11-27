import { z } from "zod";

import { compareCodeUnits, contentId, deepFreeze, safePath, snapshotPlain } from "./canonical";
import { evaluateIR, type IRArgumentValue, type IRRequest } from "./semantics";
import type { DataClassId, IRArgumentType, SecurityPolicyIR, ToolDecl } from "./types";
import { DATA_CLASSES, validateIR } from "./validate";

/**
 * Shadow: observe-only replay of recorded tool calls through a policy, and the deployment diff
 * of two policies over one log ("which calls would the new policy break?"). Pure functions over
 * the reference semantics `evaluateIR`; no enforcement, no upstream, no clock, no network.
 *
 * Fidelity: a verdict is what `createPolicyEnforcedMcpServer` would have answered, not a bare
 * PDP decision. The factory's order is mirrored exactly: an unknown tool is denied before
 * anything else; arguments are parsed against the tool's own declarations with the factory's
 * limits (the IR carries the very declarations the compiler and the factory use); only then the
 * policy decides. Cedar and `evaluateIR` agree by the equivalence tests of this package.
 *
 * Provenance: `principal` and `context` of a record are what the trusted resolver returned at
 * enforcement time, never fields the agent controls. Shadow cannot verify that; a log assembled
 * from agent-controlled fields replays nothing meaningful.
 *
 * Literal discipline: reports carry tool ids and branches **declared in the IR** (anything else
 * is a fixed placeholder), hour and data class, rule content addresses, verdicts and reason
 * codes. Argument values and names, labels, roles, the user's branch and undeclared names never
 * appear: a report is safe to sign and to show.
 */

// --- Limits -------------------------------------------------------------------------------------

/**
 * Mirrors server-factory `LIMITS` (and policy-engine `LIMITS`): argument strings and resolver text
 * ≤ 4096, sets (argument sets, labels, roles) ≤ 1000, ≤ 256 arguments per call.
 */
export const SHADOW_LIMITS = Object.freeze({
  maxRecords: 100_000,
  maxStringLength: 4_096,
  maxSetSize: 1_000,
  maxArguments: 256,
} as const);

/** What a report shows for a tool name the IR does not declare (client text never leaves the log). */
export const UNKNOWN_TOOL_LABEL = "[unknown]";
/** What a report shows for a request branch the IR does not declare. */
export const UNDECLARED_BRANCH_LABEL = "[undeclared]";

// --- Public types -------------------------------------------------------------------------------

export type ShadowCallContext = {
  readonly branch: string;
  /** Hour of day, 0..23, as the resolver recorded it. */
  readonly hour: number;
  readonly dataClass: DataClassId;
};

/**
 * One recorded `tools/call`: the resolver's view of the principal and context, the requested tool
 * name and the raw arguments. Name and arguments are judged exactly as the factory judges
 * `requestedName` and `requestedArguments`: a non-string or undeclared name is `unknown_tool`.
 */
export type ShadowCall = {
  readonly tool: string;
  readonly principal: {
    readonly agentLabels: readonly string[];
    readonly actor?: { readonly roles: readonly string[]; readonly branch: string };
  };
  readonly context: ShadowCallContext;
  /** As the client sent them; judged exactly like the factory judges `requestedArguments`. */
  readonly arguments?: unknown;
};

export type DenyReason = "policy" | "unknown_tool" | "invalid_arguments";

export type CallVerdict =
  | { readonly verdict: "would_allow"; readonly rules: readonly string[] }
  | { readonly verdict: "would_deny"; readonly reason: "policy"; readonly rules: readonly string[] }
  | { readonly verdict: "would_deny"; readonly reason: "unknown_tool" | "invalid_arguments" };

export type ReplayedCall = {
  readonly index: number;
  /** A declared tool id, or `UNKNOWN_TOOL_LABEL`. */
  readonly tool: string;
  /** `branch` is a declared branch id, or `UNDECLARED_BRANCH_LABEL`. */
  readonly context: ShadowCallContext;
} & CallVerdict;

/** A record the resolver's own schema rejects: it cannot be replayed and is never guessed. */
export type SkippedCall = {
  readonly index: number;
  readonly verdict: "skipped";
  readonly reason: "invalid_record";
  /** Schema field names and indices only. */
  readonly path: string;
};

export type ShadowResultEntry = ReplayedCall | SkippedCall;

export type ShadowReport = {
  readonly version: "shadow-v1";
  readonly irId: string;
  readonly total: number;
  readonly counts: { readonly allow: number; readonly deny: number; readonly skipped: number };
  readonly denyReasons: Readonly<Record<DenyReason, number>>;
  readonly byTool: readonly {
    readonly tool: string;
    readonly allow: number;
    readonly deny: number;
  }[];
  /** In log order. */
  readonly results: readonly ShadowResultEntry[];
};

export type ShadowChange = "unchanged_allow" | "unchanged_deny" | "newly_denied" | "newly_allowed";

export type DiffedCall = {
  readonly index: number;
  readonly tool: string;
  readonly context: ShadowCallContext;
  readonly change: ShadowChange;
  readonly base: CallVerdict;
  readonly candidate: CallVerdict;
};

export type SkippedDiff = {
  readonly index: number;
  readonly change: "skipped";
  readonly reason: "invalid_record";
  readonly path: string;
};

export type ShadowDiffEntry = DiffedCall | SkippedDiff;

export type ShadowDiffReport = {
  readonly version: "shadow-diff-v1";
  readonly baselineIrId: string;
  readonly candidateIrId: string;
  readonly total: number;
  readonly counts: Readonly<Record<ShadowChange | "skipped", number>>;
  /** Indices of the calls the candidate would break: the deployment impact. */
  readonly newlyDenied: readonly number[];
  readonly newlyAllowed: readonly number[];
  readonly byTool: readonly {
    readonly tool: string;
    readonly newlyDenied: number;
    readonly newlyAllowed: number;
  }[];
  readonly results: readonly ShadowDiffEntry[];
};

export type ShadowErrorCode = "invalid_ir" | "invalid_log" | "invalid_options" | "shadow_error";

export type ShadowFailure = {
  readonly ok: false;
  readonly code: ShadowErrorCode;
  readonly path: string;
};

export type ShadowReplayResult =
  { readonly ok: true; readonly report: ShadowReport } | ShadowFailure;
export type ShadowDiffResult =
  { readonly ok: true; readonly report: ShadowDiffReport } | ShadowFailure;

// --- Schemas ------------------------------------------------------------------------------------

/** The factory's resolver schema: text 1..4096, sets ≤ 1000 (values are never echoed unless declared). */
const text = z.string().min(1).max(SHADOW_LIMITS.maxStringLength);
const textSet = z.array(text).max(SHADOW_LIMITS.maxSetSize);

/**
 * The resolver's record of one call, without its `arguments` (judged separately). `tool` is
 * judged like the factory judges `requestedName`: never a reason to skip.
 */
const shadowCallSchema = z.strictObject({
  tool: z.unknown().optional(),
  principal: z.strictObject({
    agentLabels: textSet,
    actor: z.strictObject({ roles: textSet, branch: text }).optional(),
  }),
  context: z.strictObject({
    branch: text,
    hour: z.int().min(0).max(23),
    dataClass: z.enum(DATA_CLASSES),
  }),
});

const optionsSchema = z.strictObject({
  maxRecords: z.int().min(1).max(SHADOW_LIMITS.maxRecords).optional(),
});

const RECORD_FIELDS: ReadonlySet<string> = new Set([
  "tool",
  "principal",
  "agentLabels",
  "actor",
  "roles",
  "branch",
  "context",
  "hour",
  "dataClass",
  "arguments",
]);
const OPTION_FIELDS: ReadonlySet<string> = new Set(["maxRecords"]);

function issuePath(root: string, issue: z.core.$ZodIssue, fields: ReadonlySet<string>): string {
  const tail: PropertyKey[] = issue.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
  return safePath(root, [...issue.path, ...tail], fields);
}

// --- Argument parsing: mirror of server-factory `parseArguments` --------------------------------

function uniqueArray<T extends string | number | boolean>(
  item: z.ZodType<T>,
): z.ZodType<readonly T[]> {
  return z
    .array(item)
    .max(SHADOW_LIMITS.maxSetSize)
    .refine((values) => new Set(values).size === values.length);
}

/** Per-type value schemas, as the factory's `ARGUMENT_VALUE_SCHEMA`. */
const ARGUMENT_VALUE_SCHEMA: Readonly<Record<IRArgumentType, z.ZodType<IRArgumentValue>>> = {
  string: z.string().max(SHADOW_LIMITS.maxStringLength),
  long: z.int(),
  boolean: z.boolean(),
  "set<string>": uniqueArray(z.string().max(SHADOW_LIMITS.maxStringLength)),
  "set<long>": uniqueArray(z.int()),
  "set<boolean>": uniqueArray(z.boolean()),
};

/**
 * The factory's acceptance, step for step: `requestedArguments ?? {}`; a plain object (not an
 * array); at most `maxArguments` entries; every entry declared by the tool and of its type (sets
 * bounded and duplicate-free); every required argument present. Anything else is
 * `invalid_arguments`. `input` is already a plain-data snapshot (or absent).
 */
function parseToolArguments(
  input: unknown,
  tool: ToolDecl,
): Readonly<Record<string, IRArgumentValue>> | undefined {
  const raw: unknown = input ?? {};
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return undefined;
  }
  const entries = Object.entries(raw);
  if (entries.length > SHADOW_LIMITS.maxArguments) {
    return undefined;
  }
  const declarations = new Map(tool.arguments.map((argument) => [argument.name, argument]));
  const parsed: Record<string, IRArgumentValue> = {};
  for (const [argument, value] of entries) {
    const declaration = declarations.get(argument);
    if (declaration === undefined) {
      return undefined;
    }
    const result = ARGUMENT_VALUE_SCHEMA[declaration.type].safeParse(value);
    if (!result.success) {
      return undefined;
    }
    parsed[argument] = result.data;
  }
  if (
    tool.arguments.some((argument) => argument.required && !Object.hasOwn(parsed, argument.name))
  ) {
    return undefined;
  }
  return parsed;
}

// --- Records ------------------------------------------------------------------------------------

type ParsedCall = z.infer<typeof shadowCallSchema>;

/** A parsed resolver record: the shell, plus the arguments judged separately (shared with the twin). */
export type ParsedShadowCall =
  | {
      readonly ok: true;
      readonly call: ParsedCall;
      /** `ok: false` when the arguments themselves were not plain data (a getter, a Proxy, depth). */
      readonly arguments: { readonly ok: true; readonly value: unknown } | { readonly ok: false };
    }
  | { readonly ok: false; readonly path: string };

/** The record without its `arguments`, read through data descriptors only (no getter runs). */
function shellOf(record: object): Record<string, unknown> | undefined {
  const shell: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(record)) {
    if (key === "arguments") {
      continue;
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (descriptor === undefined || !("value" in descriptor)) {
      return undefined;
    }
    shell[key] = descriptor.value;
  }
  return shell;
}

/**
 * Strict schema per record, so one malformed record never stops the replay. The record's shell
 * (everything but `arguments`) and its `arguments` are snapshotted separately: a hostile or
 * too-deep `arguments` value cannot hide the call — it replays and is denied for its arguments,
 * as the factory would (its own snapshot of `requestedArguments` fails the same way), while a
 * shell the resolver schema rejects is skipped with a value-free path.
 */
export function parseShadowCall(record: unknown): ParsedShadowCall {
  try {
    if (typeof record !== "object" || record === null || Array.isArray(record)) {
      return { ok: false, path: "record" };
    }
    const shell = shellOf(record);
    if (shell === undefined) {
      return { ok: false, path: "record" };
    }
    const shellSnapshot = snapshotPlain(shell);
    if (!shellSnapshot.ok) {
      return { ok: false, path: safePath("record", shellSnapshot.path, RECORD_FIELDS) };
    }
    const parsed = shadowCallSchema.safeParse(shellSnapshot.value);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return {
        ok: false,
        path: issue === undefined ? "record" : issuePath("record", issue, RECORD_FIELDS),
      };
    }
    // Arguments are judged on their own: a missing key or an explicit `undefined` is "none".
    const descriptor = Object.getOwnPropertyDescriptor(record, "arguments");
    if (descriptor === undefined || ("value" in descriptor && descriptor.value === undefined)) {
      return { ok: true, call: parsed.data, arguments: { ok: true, value: undefined } };
    }
    if (!("value" in descriptor)) {
      return { ok: true, call: parsed.data, arguments: { ok: false } };
    }
    const argumentsSnapshot = snapshotPlain(descriptor.value);
    return {
      ok: true,
      call: parsed.data,
      arguments: argumentsSnapshot.ok
        ? { ok: true, value: argumentsSnapshot.value }
        : { ok: false },
    };
  } catch {
    return { ok: false, path: "record" };
  }
}

type ParsedLog =
  { readonly ok: true; readonly records: readonly ParsedShadowCall[] } | ShadowFailure;

function parseLog(log: unknown, maxRecords: number): ParsedLog {
  const invalid: ParsedLog = { ok: false, code: "invalid_log", path: "log" };
  try {
    if (!Array.isArray(log) || log.length > maxRecords) {
      return invalid;
    }
    const records: ParsedShadowCall[] = [];
    for (let index = 0; index < log.length; index += 1) {
      // Holes and accessors are not records.
      const descriptor = Object.getOwnPropertyDescriptor(log, String(index));
      records.push(
        descriptor !== undefined && "value" in descriptor
          ? parseShadowCall(descriptor.value)
          : { ok: false, path: "record" },
      );
    }
    return { ok: true, records };
  } catch {
    // A log that traps on `length` or on its slots is not a log.
    return invalid;
  }
}

function parseOptions(
  input: unknown,
): { readonly ok: true; readonly maxRecords: number } | ShadowFailure {
  if (input === undefined) {
    return { ok: true, maxRecords: SHADOW_LIMITS.maxRecords };
  }
  const snapshot = snapshotPlain(input);
  if (!snapshot.ok) {
    return {
      ok: false,
      code: "invalid_options",
      path: safePath("options", snapshot.path, OPTION_FIELDS),
    };
  }
  const parsed = optionsSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      code: "invalid_options",
      path: issue === undefined ? "options" : issuePath("options", issue, OPTION_FIELDS),
    };
  }
  return { ok: true, maxRecords: parsed.data.maxRecords ?? SHADOW_LIMITS.maxRecords };
}

function parseIr(
  input: unknown,
  root: string,
): { readonly ok: true; readonly ir: SecurityPolicyIR } | ShadowFailure {
  const validated = validateIR(input);
  if (!validated.ok) {
    // validateIR roots its paths at "ir"; name the argument instead.
    return { ok: false, code: "invalid_ir", path: `${root}${validated.path.slice("ir".length)}` };
  }
  return { ok: true, ir: validated.ir };
}

// --- Replay -------------------------------------------------------------------------------------

/** An IR with its tools and branches indexed for replay (shared with the twin). */
export type ShadowPolicy = {
  readonly ir: SecurityPolicyIR;
  readonly tools: ReadonlyMap<string, ToolDecl>;
  readonly branches: ReadonlySet<string>;
};

export function policyOf(ir: SecurityPolicyIR): ShadowPolicy {
  return {
    ir,
    tools: new Map(
      ir.resources
        .filter((resource): resource is ToolDecl => resource.kind === "tool")
        .map((tool) => [tool.id, tool]),
    ),
    branches: new Set(ir.branches.map((branch) => branch.id)),
  };
}

/** Names a report may echo: declared in some policy under consideration; everything else is a placeholder. */
export type Declared = {
  readonly tools: ReadonlySet<string>;
  readonly branches: ReadonlySet<string>;
};

export function declaredOf(...policies: readonly ShadowPolicy[]): Declared {
  return {
    tools: new Set(policies.flatMap((policy) => [...policy.tools.keys()])),
    branches: new Set(policies.flatMap((policy) => [...policy.branches])),
  };
}

export function toolLabel(requested: unknown, declared: Declared): string {
  return typeof requested === "string" && declared.tools.has(requested)
    ? requested
    : UNKNOWN_TOOL_LABEL;
}

/** The steps before the policy, in the factory's order; `ready` carries the request the PDP judges. */
export type PreparedCall =
  | { readonly kind: "unknown_tool" }
  | { readonly kind: "invalid_arguments"; readonly tool: ToolDecl }
  | { readonly kind: "ready"; readonly tool: ToolDecl; readonly request: IRRequest };

/** The factory's order: unknown tool (a non-string name included), then arguments; then the policy may run. */
export function prepareCall(
  policy: ShadowPolicy,
  record: Extract<ParsedShadowCall, { ok: true }>,
): PreparedCall {
  const requested: unknown = record.call.tool;
  const tool = typeof requested === "string" ? policy.tools.get(requested) : undefined;
  if (tool === undefined) {
    return { kind: "unknown_tool" };
  }
  const args = record.arguments.ok ? parseToolArguments(record.arguments.value, tool) : undefined;
  if (args === undefined) {
    return { kind: "invalid_arguments", tool };
  }
  const { principal, context } = record.call;
  return {
    kind: "ready",
    tool,
    request: {
      agentLabels: principal.agentLabels,
      ...(principal.actor === undefined
        ? {}
        : { actor: { roles: principal.actor.roles, branch: principal.actor.branch } }),
      action: "invoke",
      target: { kind: "tool", tool: tool.id },
      facts: {
        targetBranch: context.branch,
        targetDataClass: context.dataClass,
        hour: context.hour,
      },
      arguments: args,
    },
  };
}

function replayCall(
  policy: ShadowPolicy,
  record: Extract<ParsedShadowCall, { ok: true }>,
): CallVerdict {
  const prepared = prepareCall(policy, record);
  if (prepared.kind !== "ready") {
    return { verdict: "would_deny", reason: prepared.kind };
  }
  const decision = evaluateIR(policy.ir, prepared.request);
  return decision.decision === "allow"
    ? { verdict: "would_allow", rules: decision.rules }
    : { verdict: "would_deny", reason: "policy", rules: decision.rules };
}

export function contextOf(call: ParsedCall, declared: Declared): ShadowCallContext {
  return {
    branch: declared.branches.has(call.context.branch)
      ? call.context.branch
      : UNDECLARED_BRANCH_LABEL,
    hour: call.context.hour,
    dataClass: call.context.dataClass,
  };
}

function sortedByTool<T extends { readonly tool: string }>(entries: Iterable<T>): T[] {
  return [...entries].sort((left, right) => compareCodeUnits(left.tool, right.tool));
}

function replay(irInput: unknown, logInput: unknown, optionsInput: unknown): ShadowReplayResult {
  const policy = parseIr(irInput, "ir");
  if (!policy.ok) {
    return policy;
  }
  const options = parseOptions(optionsInput);
  if (!options.ok) {
    return options;
  }
  const log = parseLog(logInput, options.maxRecords);
  if (!log.ok) {
    return log;
  }
  const prepared = policyOf(policy.ir);
  const declared = declaredOf(prepared);
  const counts = { allow: 0, deny: 0, skipped: 0 };
  const denyReasons: Record<DenyReason, number> = {
    policy: 0,
    unknown_tool: 0,
    invalid_arguments: 0,
  };
  const byTool = new Map<string, { tool: string; allow: number; deny: number }>();
  const results: ShadowResultEntry[] = [];
  for (const [index, record] of log.records.entries()) {
    if (!record.ok) {
      counts.skipped += 1;
      results.push({ index, verdict: "skipped", reason: "invalid_record", path: record.path });
      continue;
    }
    const verdict = replayCall(prepared, record);
    const tool = toolLabel(record.call.tool, declared);
    const perTool = byTool.get(tool) ?? { tool, allow: 0, deny: 0 };
    byTool.set(tool, perTool);
    if (verdict.verdict === "would_allow") {
      counts.allow += 1;
      perTool.allow += 1;
    } else {
      counts.deny += 1;
      perTool.deny += 1;
      denyReasons[verdict.reason] += 1;
    }
    results.push({ index, tool, context: contextOf(record.call, declared), ...verdict });
  }
  const report: ShadowReport = {
    version: "shadow-v1",
    irId: contentId("ir", policy.ir),
    total: log.records.length,
    counts,
    denyReasons,
    byTool: sortedByTool(byTool.values()),
    results,
  };
  return { ok: true, report: deepFreeze(report) };
}

function classify(base: CallVerdict, candidate: CallVerdict): ShadowChange {
  const wasAllowed = base.verdict === "would_allow";
  const isAllowed = candidate.verdict === "would_allow";
  if (wasAllowed === isAllowed) {
    return wasAllowed ? "unchanged_allow" : "unchanged_deny";
  }
  return wasAllowed ? "newly_denied" : "newly_allowed";
}

function diff(
  baselineInput: unknown,
  candidateInput: unknown,
  logInput: unknown,
  optionsInput: unknown,
): ShadowDiffResult {
  const baseline = parseIr(baselineInput, "baseline");
  if (!baseline.ok) {
    return baseline;
  }
  const candidate = parseIr(candidateInput, "candidate");
  if (!candidate.ok) {
    return candidate;
  }
  const options = parseOptions(optionsInput);
  if (!options.ok) {
    return options;
  }
  const log = parseLog(logInput, options.maxRecords);
  if (!log.ok) {
    return log;
  }
  const before = policyOf(baseline.ir);
  const after = policyOf(candidate.ir);
  const declared = declaredOf(before, after);
  const counts: Record<ShadowChange | "skipped", number> = {
    unchanged_allow: 0,
    unchanged_deny: 0,
    newly_denied: 0,
    newly_allowed: 0,
    skipped: 0,
  };
  const newlyDenied: number[] = [];
  const newlyAllowed: number[] = [];
  const byTool = new Map<string, { tool: string; newlyDenied: number; newlyAllowed: number }>();
  const results: ShadowDiffEntry[] = [];
  for (const [index, record] of log.records.entries()) {
    if (!record.ok) {
      counts.skipped += 1;
      results.push({ index, change: "skipped", reason: "invalid_record", path: record.path });
      continue;
    }
    const base = replayCall(before, record);
    const next = replayCall(after, record);
    const change = classify(base, next);
    counts[change] += 1;
    const tool = toolLabel(record.call.tool, declared);
    const perTool = byTool.get(tool) ?? { tool, newlyDenied: 0, newlyAllowed: 0 };
    byTool.set(tool, perTool);
    if (change === "newly_denied") {
      newlyDenied.push(index);
      perTool.newlyDenied += 1;
    } else if (change === "newly_allowed") {
      newlyAllowed.push(index);
      perTool.newlyAllowed += 1;
    }
    results.push({
      index,
      tool,
      context: contextOf(record.call, declared),
      change,
      base,
      candidate: next,
    });
  }
  const report: ShadowDiffReport = {
    version: "shadow-diff-v1",
    baselineIrId: contentId("ir", baseline.ir),
    candidateIrId: contentId("ir", candidate.ir),
    total: log.records.length,
    counts,
    newlyDenied,
    newlyAllowed,
    byTool: sortedByTool(byTool.values()),
    results,
  };
  return { ok: true, report: deepFreeze(report) };
}

// --- Entry points -------------------------------------------------------------------------------

/**
 * Replays a recorded log through the policy: per call, the verdict the enforcing server would
 * have given. Never throws; a malformed record is `skipped`, an invalid IR, log or options is a
 * failure with a value-free path, an internal failure is `shadow_error`.
 */
export function shadowReplay(ir: unknown, log: unknown, options?: unknown): ShadowReplayResult {
  try {
    return replay(ir, log, options);
  } catch {
    return { ok: false, code: "shadow_error", path: "shadow" };
  }
}

/**
 * The deployment impact of replacing `baseline` by `candidate`: every recorded call classified as
 * unchanged, newly denied (what the deployment breaks) or newly allowed. Never throws.
 */
export function shadowDiff(
  baseline: unknown,
  candidate: unknown,
  log: unknown,
  options?: unknown,
): ShadowDiffResult {
  try {
    return diff(baseline, candidate, log, options);
  } catch {
    return { ok: false, code: "shadow_error", path: "shadow" };
  }
}
