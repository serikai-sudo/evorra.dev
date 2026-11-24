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
]) satisfies z.ZodType<AuthzRequest>;

const entity = z.union([
  z.strictObject({ uid: agentRef, attrs: z.strictObject({ labels: stringSet }) }),
  z.strictObject({ uid: userRef, attrs: z.strictObject({ roles: stringSet, branch: text }) }),
  z.strictObject({ uid: toolRef, attrs: z.strictObject({ server: text, sensitivity: text }) }),
  z.strictObject({
    uid: dataResourceRef,
    attrs: z.strictObject({ dataClass: z.enum(DATA_CLASSES), branch: text }),
  }),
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
 * Converts zod issues into diagnostics carrying the path and issue code only.
 * Input values are never echoed (they may hold banking-secrecy data).
 */
export function issuesToDiagnostics(code: DiagnosticCode, error: z.ZodError): Diagnostic[] {
  return error.issues.map((issue) => {
    const path = issue.path.map(String).join(".") || "(root)";
    return { code, severity: "error", message: `${path}: ${issue.code}`, path };
  });
}
