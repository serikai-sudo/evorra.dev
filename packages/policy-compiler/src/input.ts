import type { ArgumentType, AuthzAction, DataClass } from "@mcpshield/policy-engine";
import { snapshotPlainData } from "@mcpshield/policy-engine";
import { z } from "zod";

import type {
  CompileDiagnostic,
  CompileDiagnosticCode,
  CompileProposal,
  CompilerContext,
} from "./types";

/** Hard input bounds; rendered rules stay far below the engine's complexity limits. */
export const LIMITS = {
  maxRequirementLength: 8_000,
  maxNameLength: 256,
  maxVocabulary: 256,
  maxRules: 200,
  maxSetPerRule: 16,
  maxConstraints: 32,
  maxInValues: 64,
  maxLiteralLength: 1_024,
  maxQuestions: 10,
  maxQuestionLength: 500,
} as const;

// --- Text safety ----------------------------------------------------------------------------

/** Bidi controls and invisible characters: text that renders differently from what it does. */
const INVISIBLE_OR_BIDI: readonly (readonly [number, number])[] = [
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

/**
 * Rejects C0/C1 control characters, bidi controls and invisible characters ("trojan source").
 * Cedar would accept them with a warning only. Prose may keep tab and line breaks.
 */
export function isSafeText(value: string, allowLineBreaks: boolean): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20) {
      if (allowLineBreaks && (code === 0x09 || code === 0x0a || code === 0x0d)) {
        continue;
      }
      return false;
    }
    if (code >= 0x7f && code <= 0x9f) {
      return false;
    }
    if (INVISIBLE_OR_BIDI.some(([from, to]) => code >= from && code <= to)) {
      return false;
    }
  }
  return true;
}

// --- Enumerations mirrored from the engine contract -------------------------------------------

const DATA_CLASSES = [
  "public",
  "internal",
  "pii",
  "banking_secrecy",
] as const satisfies readonly DataClass[];
const ACTIONS = ["invokeTool", "readData", "writeData"] as const satisfies readonly AuthzAction[];
const ARGUMENT_TYPES = [
  "string",
  "long",
  "boolean",
  "set<string>",
  "set<long>",
  "set<boolean>",
] as const satisfies readonly ArgumentType[];

// Compile-time proof that the mirrors are complete, not just subsets.
type Missing<Full, Mirror> = Exclude<Full, Mirror> extends never ? true : never;
export const ENUMS_COMPLETE: [
  Missing<DataClass, (typeof DATA_CLASSES)[number]>,
  Missing<AuthzAction, (typeof ACTIONS)[number]>,
  Missing<ArgumentType, (typeof ARGUMENT_TYPES)[number]>,
] = [true, true, true];

// --- Schemas ------------------------------------------------------------------------------------

const name = z
  .string()
  .min(1)
  .max(LIMITS.maxNameLength)
  .refine((value) => isSafeText(value, false));

const literal = z
  .string()
  .max(LIMITS.maxLiteralLength)
  .refine((value) => isSafeText(value, false));

export const requirementSchema = z
  .string()
  .min(1)
  .max(LIMITS.maxRequirementLength)
  .refine((value) => value.trim().length > 0 && isSafeText(value, true));

const argumentSpec = z.strictObject({
  type: z.enum(ARGUMENT_TYPES),
  required: z.boolean().exactOptional(),
});

export const contextSchema = z.strictObject({
  tools: z
    .array(
      z.strictObject({
        id: name,
        arguments: z.record(z.string().min(1).max(LIMITS.maxNameLength), argumentSpec),
      }),
    )
    .max(LIMITS.maxVocabulary),
  agentLabels: z.array(name).max(LIMITS.maxVocabulary),
  userRoles: z.array(name).max(LIMITS.maxVocabulary),
  branches: z.array(name).max(LIMITS.maxVocabulary).exactOptional(),
}) satisfies z.ZodType<CompilerContext>;

const dataClass = z.enum(DATA_CLASSES);
const smallSet = <Item extends z.ZodType>(item: Item) =>
  z.array(item).min(1).max(LIMITS.maxSetPerRule);

const argumentConstraint = z.discriminatedUnion("op", [
  z.strictObject({ name, op: z.enum(["lte", "gte"]), value: z.int() }),
  z.strictObject({ name, op: z.literal("eq"), value: z.union([literal, z.int(), z.boolean()]) }),
  z.strictObject({
    name,
    op: z.literal("in"),
    value: z.union([
      z.array(literal).min(1).max(LIMITS.maxInValues),
      z.array(z.int()).min(1).max(LIMITS.maxInValues),
    ]),
  }),
]);

const intent = z.strictObject({
  effect: z.enum(["permit", "forbid"]),
  principalLabels: smallSet(name).exactOptional(),
  actions: z.array(z.enum(ACTIONS)).min(1).max(ACTIONS.length),
  resource: z.union([
    z.strictObject({ tool: name }),
    z.strictObject({ anyTool: z.literal(true) }),
    z.strictObject({ dataClass }),
    z.strictObject({ anyData: z.literal(true) }),
  ]),
  conditions: z
    .strictObject({
      branchMatchesOnBehalfOf: z.literal(true).exactOptional(),
      onBehalfOfRoles: smallSet(name).exactOptional(),
      branchIn: smallSet(name).exactOptional(),
      hourRange: z
        .strictObject({ from: z.int().min(0).max(23), to: z.int().min(1).max(24) })
        .exactOptional(),
      dataClassIn: smallSet(dataClass).exactOptional(),
      argumentConstraints: z
        .array(argumentConstraint)
        .min(1)
        .max(LIMITS.maxConstraints)
        .exactOptional(),
    })
    .exactOptional(),
});

export const proposalSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("policies"),
    rules: z.array(intent).min(1).max(LIMITS.maxRules),
  }),
  z.strictObject({
    kind: z.literal("clarification"),
    questions: z
      .array(
        z
          .string()
          .min(1)
          .max(LIMITS.maxQuestionLength)
          .refine((value) => isSafeText(value, true)),
      )
      .min(1)
      .max(LIMITS.maxQuestions),
  }),
]) satisfies z.ZodType<CompileProposal>;

// --- Diagnostics ----------------------------------------------------------------------------------

export function diagnostic(
  code: CompileDiagnosticCode,
  message: string,
  path?: string,
): CompileDiagnostic {
  return path === undefined
    ? { code, severity: "error", message }
    : { code, severity: "error", message, path };
}

/** Field names of the compiler's own schemas: the only non-index path segments ever echoed. */
const PATH_FIELDS: ReadonlySet<string> = new Set([
  "actions",
  "agentLabels",
  "anyData",
  "anyTool",
  "argumentConstraints",
  "arguments",
  "branchIn",
  "branchMatchesOnBehalfOf",
  "branches",
  "conditions",
  "context",
  "dataClass",
  "dataClassIn",
  "effect",
  "from",
  "hourRange",
  "id",
  "kind",
  "name",
  "onBehalfOfRoles",
  "op",
  "principalLabels",
  "proposal",
  "questions",
  "required",
  "requirement",
  "resource",
  "rules",
  "to",
  "tool",
  "tools",
  "type",
  "userRoles",
  "value",
]);

/**
 * Keys outside the schema (record keys such as argument names, or keys the model invented)
 * are caller- or model-controlled text, so they are replaced by `[key]`.
 */
function safeSegment(segment: string): string {
  return /^\d+$/.test(segment) || PATH_FIELDS.has(segment) ? segment : "[key]";
}

function joinPath(root: string, segments: readonly PropertyKey[]): string {
  return [root, ...segments.map((segment) => safeSegment(String(segment)))].join(".");
}

function compareText(left: string | undefined, right: string | undefined): number {
  const a = left ?? "";
  const b = right ?? "";
  if (a === b) {
    return 0;
  }
  return a < b ? -1 : 1;
}

/** Total, locale-independent order (same rule as the engine). */
export function sortDiagnostics(diagnostics: readonly CompileDiagnostic[]): CompileDiagnostic[] {
  return diagnostics.toSorted(
    (left, right) =>
      compareText(left.code, right.code) ||
      compareText(left.policyId, right.policyId) ||
      compareText(left.path, right.path) ||
      compareText(left.message, right.message),
  );
}

export type Parsed<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly errors: CompileDiagnostic[] };

/**
 * Untrusted input boundary: plain-data snapshot (engine primitive), then a strict zod parse.
 * Diagnostics carry the path and issue code only, never values.
 */
export function parseUntrusted<Output>(
  schema: z.ZodType<Output>,
  input: unknown,
  root: string,
  code: CompileDiagnosticCode,
): Parsed<Output> {
  const snapshot = snapshotPlainData(input);
  if (!snapshot.ok) {
    const path = snapshot.path === "(root)" ? root : joinPath(root, snapshot.path.split("."));
    return {
      ok: false,
      errors: [diagnostic(code, `${path}: not_plain_data`, path)],
    };
  }
  const parsed = schema.safeParse(snapshot.value);
  if (!parsed.success) {
    return {
      ok: false,
      errors: parsed.error.issues.map((issue) => {
        const path = joinPath(root, issue.path);
        return diagnostic(code, `${path}: ${issue.code}`, path);
      }),
    };
  }
  return { ok: true, value: parsed.data };
}
