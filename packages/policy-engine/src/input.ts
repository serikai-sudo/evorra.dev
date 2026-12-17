import { z } from "zod";

import type {
  AuthorizationBundle,
  AuthzRequest,
  DataClass,
  Diagnostic,
  DiagnosticCode,
  ValidationBundle,
} from "./types";

/** Hard input bounds: a PDP must not be exhaustible by oversized input. */
export const LIMITS = {
  maxPolicies: 1_000,
  maxPolicySourceLength: 65_536,
  maxSchemaLength: 262_144,
  maxEntities: 10_000,
  maxStringLength: 4_096,
  maxSetSize: 1_000,
  maxArguments: 256,
  /** Object/array nesting accepted in request and bundle input (v1 needs at most 6). */
  maxInputDepth: 8,
  /**
   * Cedar's WASM build recurses over expression depth and traps (WebAssembly stack overflow)
   * from ~109 nested brackets or ~307 chained `+`/`.`/`if` links, which breaks the
   * process-wide instance. These caps keep a >= 1.5x margin (measured: depth 32 with 128
   * links and depth 16 with 200 links still evaluate). See policy-limits.test.ts.
   */
  maxNestingDepth: 16,
  maxChainOperators: 128,
} as const;

/** Policy ids are stable identifiers reported in decisions and evidence. */
export const POLICY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Identifier syntax usable with dot access in policies: `context.arguments.<name>`. */
export const ARGUMENT_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/**
 * Identifiers reserved by the Cedar policy grammar: `context.arguments.<word>` does not parse.
 * Verified against the pinned Cedar build in schema-v1.test.ts. `__cedar` is covered by the
 * `__` prefix rule.
 */
export const RESERVED_IDENTIFIERS: readonly string[] = [
  "else",
  "false",
  "has",
  "if",
  "in",
  "is",
  "like",
  "then",
  "true",
];

const RESERVED = new Set(RESERVED_IDENTIFIERS);

export function isValidArgumentName(name: string): boolean {
  return ARGUMENT_NAME_PATTERN.test(name) && !name.startsWith("__") && !RESERVED.has(name);
}

/**
 * zod's record() silently drops an own `__proto__` key instead of validating it. Dropping input
 * is a parser differential (the PDP would judge a different object than the caller holds, e.g.
 * without one forbid policy), so such input is rejected before the record is parsed.
 */
export function hasNoOwnProtoKey(input: unknown): boolean {
  return typeof input !== "object" || input === null || !Object.hasOwn(input, "__proto__");
}

const DATA_CLASSES = [
  "public",
  "internal",
  "pii",
  "banking_secrecy",
] as const satisfies readonly DataClass[];

const text = z.string().min(1).max(LIMITS.maxStringLength);
const stringSet = z.array(text).max(LIMITS.maxSetSize);

const agentRef = z.strictObject({ type: z.literal("Agent"), id: text });
const userRef = z.strictObject({ type: z.literal("User"), id: text });
const toolRef = z.strictObject({ type: z.literal("Tool"), id: text });
const dataResourceRef = z.strictObject({ type: z.literal("DataResource"), id: text });
/** Bidi controls and invisible characters: text that renders differently from what it does. */
const INVISIBLE_OR_BIDI: readonly (readonly [number, number])[] = [
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2069],
  [0xfeff, 0xfeff],
];

/**
 * No C0/C1 controls, bidi or invisible characters: the rule of policy-compiler and security-ir,
 * copied because neither may be a dependency of the engine. Applied to the admission model only.
 * Cedar compares these attributes byte for byte and accepts any of these characters, so a
 * `bin` with a NUL or a `country` with U+202E reaches the policy, and the example policy, which
 * reads only the two outcomes, would allow it (measured against the pinned Cedar build).
 */
function isAdmissionSafe(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      return false;
    }
    if (INVISIBLE_OR_BIDI.some(([from, to]) => code >= from && code <= to)) {
      return false;
    }
  }
  return true;
}

const admissionText = text.refine(isAdmissionSafe);

const applicationRef = z.strictObject({ type: z.literal("Application"), id: text });
const platformRef = z.strictObject({ type: z.literal("Platform"), id: text });

const argumentValue = z.union([
  z.string().max(LIMITS.maxStringLength),
  z.int(),
  z.boolean(),
  z.array(z.string().max(LIMITS.maxStringLength)).max(LIMITS.maxSetSize),
  z.array(z.int()).max(LIMITS.maxSetSize),
  z.array(z.boolean()).max(LIMITS.maxSetSize),
]);

const argumentsRecord = z
  .unknown()
  .refine(hasNoOwnProtoKey)
  .pipe(
    z
      .record(z.string().refine(isValidArgumentName), argumentValue)
      .refine((args) => Object.keys(args).length <= LIMITS.maxArguments),
  );

const context = z.strictObject({
  onBehalfOf: userRef.exactOptional(),
  branch: text,
  hour: z.int().min(0).max(23),
  dataClass: z.enum(DATA_CLASSES),
  arguments: argumentsRecord,
});

const admissionContext = z.strictObject({ snapshotDate: admissionText });

export const authzRequestSchema = z.discriminatedUnion("action", [
  z.strictObject({
    principal: agentRef,
    action: z.literal("invokeTool"),
    resource: toolRef,
    context,
  }),
  z.strictObject({
    principal: agentRef,
    action: z.enum(["readData", "writeData"]),
    resource: dataResourceRef,
    context,
  }),
  z.strictObject({
    principal: applicationRef,
    action: z.literal("approveAdmission"),
    resource: platformRef,
    context: admissionContext,
  }),
]) satisfies z.ZodType<AuthzRequest>;

const entity = z.union([
  z.strictObject({ uid: agentRef, attrs: z.strictObject({ labels: stringSet }) }),
  z.strictObject({ uid: userRef, attrs: z.strictObject({ roles: stringSet, branch: text }) }),
  z.strictObject({ uid: toolRef, attrs: z.strictObject({ server: text, sensitivity: text }) }),
  z.strictObject({
    uid: dataResourceRef,
    attrs: z.strictObject({ dataClass: z.enum(DATA_CLASSES), branch: text }),
  }),
  z.strictObject({
    uid: applicationRef,
    attrs: z.strictObject({
      bin: admissionText,
      country: admissionText,
      kzBvuOutcome: admissionText,
      ofacOutcome: admissionText,
      emailDomainOutcome: admissionText,
    }),
  }),
  z.strictObject({ uid: platformRef, attrs: z.strictObject({ deploymentId: admissionText }) }),
]);

const policySet = z
  .unknown()
  .refine(hasNoOwnProtoKey)
  .pipe(
    z
      .record(
        z.string().regex(POLICY_ID_PATTERN),
        z.string().min(1).max(LIMITS.maxPolicySourceLength),
      )
      .refine((policies) => Object.keys(policies).length <= LIMITS.maxPolicies),
  );

const schemaSource = z.string().min(1).max(LIMITS.maxSchemaLength);

export const validationBundleSchema = z.strictObject({
  policies: policySet,
  schema: schemaSource,
}) satisfies z.ZodType<ValidationBundle>;

export const authorizationBundleSchema = z.strictObject({
  policies: policySet,
  schema: schemaSource,
  entities: z.array(entity).max(LIMITS.maxEntities),
}) satisfies z.ZodType<AuthorizationBundle>;

/**
 * Renders an input path for diagnostics. Argument names are caller data (a caller may use an
 * account number as a key), so nothing below `context.arguments` is echoed.
 */
export function safePath(segments: readonly PropertyKey[]): string {
  const parts = segments.map(String);
  if (parts[0] === "context" && parts[1] === "arguments") {
    return "context.arguments";
  }
  return parts.join(".") || "(root)";
}

/**
 * Converts zod issues into diagnostics carrying the path and issue code only.
 * Input values are never echoed (they may hold banking-secrecy data).
 */
export function issuesToDiagnostics(code: DiagnosticCode, error: z.ZodError): Diagnostic[] {
  return error.issues.map((issue) => {
    const path = safePath(issue.path);
    return { code, severity: "error", message: `${path}: ${issue.code}`, path };
  });
}

// --- Plain-data snapshot ------------------------------------------------------------------

const LONE_SURROGATE = /[\uD800-\uDFFF]/u;

export type Snapshot =
  { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly path: string };

/**
 * Copies input into null-prototype objects holding only own enumerable data properties, so
 * the PDP judges exactly the caller's data: no inherited (or polluted Object.prototype)
 * properties, no getters run, no Proxy traps beyond descriptor reads, no symbol keys, no
 * array holes, no own `__proto__` key, no ill-formed UTF-16 strings. Fails closed with the
 * offending path; never echoes values.
 */
export function snapshotPlainData(input: unknown): Snapshot {
  return snapshotAt(input, [], 0);
}

function snapshotAt(input: unknown, path: readonly PropertyKey[], depth: number): Snapshot {
  const fail: Snapshot = { ok: false, path: safePath(path) };
  if (typeof input === "string") {
    return LONE_SURROGATE.test(input) ? fail : { ok: true, value: input };
  }
  if (typeof input === "number" || typeof input === "boolean" || input === null) {
    return { ok: true, value: input };
  }
  if (typeof input !== "object" || depth >= LIMITS.maxInputDepth) {
    return fail;
  }
  if (Object.getOwnPropertySymbols(input).length > 0) {
    return fail;
  }

  if (Array.isArray(input)) {
    const copy: unknown[] = [];
    const length = Object.getOwnPropertyDescriptor(input, "length");
    if (length === undefined || typeof length.value !== "number") {
      return fail;
    }
    for (let index = 0; index < length.value; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(input, String(index));
      if (descriptor === undefined || !("value" in descriptor)) {
        return { ok: false, path: safePath([...path, index]) };
      }
      const child = snapshotAt(descriptor.value, [...path, index], depth + 1);
      if (!child.ok) {
        return child;
      }
      copy.push(child.value);
    }
    return { ok: true, value: copy };
  }

  const prototype: unknown = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) {
    return fail;
  }
  const copy: Record<string, unknown> = {};
  Object.setPrototypeOf(copy, null);
  for (const key of Object.getOwnPropertyNames(input)) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (
      key === "__proto__" ||
      LONE_SURROGATE.test(key) ||
      descriptor === undefined ||
      descriptor.enumerable !== true ||
      !("value" in descriptor)
    ) {
      return { ok: false, path: safePath([...path, key]) };
    }
    const child = snapshotAt(descriptor.value, [...path, key], depth + 1);
    if (!child.ok) {
      return child;
    }
    copy[key] = child.value;
  }
  return { ok: true, value: copy };
}

// --- Policy and schema complexity -----------------------------------------------------------

export type SourceComplexity = {
  readonly nestingDepth: number;
  readonly chainOperators: number;
};

/**
 * Lexical upper bound of the recursion Cedar needs for a source text. Skips string literals
 * and `//` comments. Counts bracket nesting and every link that can deepen an expression tree
 * (`.`, `+`, `-`, `*`, `if`). `&&`/`||` are not counted: Cedar handles long chains of them
 * without recursion (verified up to 40 000). Counting all links of a policy over-approximates
 * depth, which errs on the safe side.
 */
export function measureSource(source: string, brackets: "policy" | "schema"): SourceComplexity {
  const opening = brackets === "policy" ? "([{" : "([{<";
  const closing = brackets === "policy" ? ")]}" : ")]}>";
  let depth = 0;
  let nestingDepth = 0;
  let chainOperators = 0;
  let index = 0;
  while (index < source.length) {
    const char = source.charAt(index);
    if (char === '"') {
      index += 1;
      while (index < source.length && source.charAt(index) !== '"') {
        index += source.charAt(index) === "\\" ? 2 : 1;
      }
      index += 1;
      continue;
    }
    if (char === "/" && source.charAt(index + 1) === "/") {
      const lineEnd = source.indexOf("\n", index);
      index = lineEnd === -1 ? source.length : lineEnd + 1;
      continue;
    }
    if (/[A-Za-z_]/.test(char)) {
      let end = index + 1;
      while (end < source.length && /[A-Za-z0-9_]/.test(source.charAt(end))) {
        end += 1;
      }
      if (brackets === "policy" && source.slice(index, end) === "if") {
        chainOperators += 1;
      }
      index = end;
      continue;
    }
    if (opening.includes(char)) {
      depth += 1;
      nestingDepth = Math.max(nestingDepth, depth);
    } else if (closing.includes(char)) {
      depth = Math.max(0, depth - 1);
    } else if (brackets === "policy" && ".+-*".includes(char)) {
      chainOperators += 1;
    }
    index += 1;
  }
  return { nestingDepth, chainOperators };
}

export function exceedsPolicyLimits(complexity: SourceComplexity): boolean {
  return (
    complexity.nestingDepth > LIMITS.maxNestingDepth ||
    complexity.chainOperators > LIMITS.maxChainOperators
  );
}
