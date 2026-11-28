import { createHash, randomUUID } from "node:crypto";

import {
  createConcurrencyLimiter,
  withDeadline,
  type ConcurrencyLimiter,
  type LimitOutcome,
} from "@mcpshield/pep/primitives";
import {
  buildAuthzSchemaV1,
  snapshotPlainData,
  type ArgumentSpec,
  type ArgumentType,
  type ArgumentValue,
  type AuthzDecision,
  type AuthzRequest,
  type Entity,
  type PolicyEngine,
  type ValidationBundle,
} from "@mcpshield/policy-engine";
import {
  McpServer,
  type CallToolResult,
  type JSONObject,
  type ListToolsResult,
  type Tool,
} from "@modelcontextprotocol/server";
import { z } from "zod";

import { createMetricsRecorder, type MetricMethod, type MetricsRecorder } from "./metrics";
import { createQuotaGate, type QuotaGate } from "./quota-binding";
import { type ManifestBindingDetail, validateManifestBinding } from "./tool-manifest-binding";
import type {
  AuditEvent,
  AuditSink,
  AuthorizeDenyCode,
  McpContentItem,
  PolicyEnforcedServerConfig,
  PrincipalResolver,
  ResolvedPrincipal,
  ToolSpec,
  UpstreamErrorCode,
  UpstreamToolExecutor,
} from "./types";
import { buildToolVisibility } from "./visibility";

// --- Fixed texts and limits ---------------------------------------------------------------

/** The only texts a caller ever sees on failure. They never depend on the policy or input. */
export const RESPONSE_TEXT = Object.freeze({
  denied: "Access denied by security policy",
  checkFailed: "Access check failed",
  executionFailed: "Tool execution failed",
} as const);

type ResponseText = (typeof RESPONSE_TEXT)[keyof typeof RESPONSE_TEXT];

/** Input limits mirror policy-engine LIMITS (the PDP enforces them again). */
const LIMITS = Object.freeze({
  maxStringLength: 4_096,
  maxSetSize: 1_000,
  maxArguments: 256,
  maxTools: 1_000,
  maxDescriptionLength: 1_024,
  maxServerNameLength: 128,
  maxServerVersionLength: 64,
  /** PDP answers: as many reasons as the engine allows policies; ids as POLICY_ID_PATTERN. */
  maxReasons: 1_000,
  maxReasonLength: 128,
  maxDiagnostics: 1_000,
  /** Upstream results. */
  maxContentItems: 256,
  maxContentLength: 4_194_304,
} as const);

const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
/**
 * Port deadlines and admission bounds. The defaults are finite but far beyond what a legitimate
 * deployment reaches: a hanging resolver or sink becomes the ordinary failure of that port, and
 * a flood is turned away instead of consuming memory.
 */
const DEFAULT_RESOLVER_TIMEOUT_MS = 30_000;
const DEFAULT_SINK_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_IN_FLIGHT = 256;
const DEFAULT_MAX_QUEUE = 1_024;
/**
 * A `tools/list` is cheap, so its own bound is a quarter of the call bound: a flood of them is
 * turned away long before it can push `tools/call` out of the queue. These apply only when the
 * caller gives neither the flat bound nor `limiters`.
 */
const DEFAULT_LIST_MAX_IN_FLIGHT = 64;
const DEFAULT_LIST_MAX_QUEUE = 256;
const portTimeoutSchema = z.int().min(100).max(300_000);

/** MCP tool-name rule; also keeps names safe as Cedar literals and in audit records. */
const TOOL_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** SemVer 2.0.0 (semver.org). */
const SEMVER_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

const DATA_CLASSES = ["public", "internal", "pii", "banking_secrecy"] as const;

const ARGUMENT_TYPES = [
  "string",
  "long",
  "boolean",
  "set<string>",
  "set<long>",
  "set<boolean>",
] as const satisfies readonly ArgumentType[];

/** C0/C1 controls, line/paragraph separators, bidi and invisible formatting characters. */
function isSafeText(value: string): boolean {
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (
      code < 0x20 ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x61c ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x2028 && code <= 0x202e) ||
      (code >= 0x2060 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      return false;
    }
  }
  return true;
}

// --- Config errors ------------------------------------------------------------------------

export type ServerFactoryConfigField =
  | "config"
  | "bundle"
  | "vocabulary"
  | "pdp"
  | "upstream"
  | "principalResolver"
  | "audit"
  | "upstreamTimeoutMs"
  | "resolverTimeoutMs"
  | "sinkTimeoutMs"
  | "maxInFlight"
  | "maxQueue"
  | "limiters"
  | "quota"
  | "metrics"
  | "maxRequestBudgetMs"
  /** Not a field: the port deadlines together exceed `maxRequestBudgetMs`. */
  | "request_budget"
  /** Thrown only by `createHardenedMcpServer` (`./hardened`), never by the factory itself. */
  | "worker"
  | "manifest"
  | "manifestVerifier"
  | "irHash"
  | "upstreamBindings"
  | "serverName"
  | "serverVersion";

/** Thrown only by the factory itself. The message names the field, never a value. */
export class ServerFactoryError extends Error {
  public readonly code = "invalid_config";
  public readonly field: ServerFactoryConfigField;
  /**
   * Why a tool manifest did not bind, when that is the reason: a fixed code and a path of schema
   * field names and indices. It is a property and not part of `message`, so an operator can place
   * the mismatch in their own manifest while the thrown text still names only the field.
   */
  public readonly detail?: ManifestBindingDetail;

  public constructor(field: ServerFactoryConfigField, detail?: ManifestBindingDetail) {
    super(`invalid_config: ${field}`);
    this.name = "ServerFactoryError";
    this.field = field;
    if (detail !== undefined) {
      this.detail = detail;
    }
  }
}

/** A manifest is optional, but a manifest without its three companions enforces nothing. */
const MANIFEST_FIELDS = [
  "manifest",
  "manifestVerifier",
  "irHash",
  "upstreamBindings",
] as const satisfies readonly ServerFactoryConfigField[];

/**
 * Read once into locals: a config whose `manifest` is a getter must not be able to answer with the
 * manifest here and with `undefined` at the branch that decides whether to check the binding.
 */
function manifestFieldsOf(
  config: PolicyEnforcedServerConfig,
): Readonly<Record<(typeof MANIFEST_FIELDS)[number], unknown>> {
  return {
    manifest: config.manifest,
    manifestVerifier: config.manifestVerifier,
    irHash: config.irHash,
    upstreamBindings: config.upstreamBindings,
  };
}

function missingManifestField(
  given: Readonly<Record<(typeof MANIFEST_FIELDS)[number], unknown>>,
): ServerFactoryConfigField | undefined {
  if (MANIFEST_FIELDS.every((field) => given[field] === undefined)) {
    return undefined;
  }
  return MANIFEST_FIELDS.find((field) => given[field] === undefined);
}

// --- Schemas ------------------------------------------------------------------------------

const text = z.string().min(1).max(LIMITS.maxStringLength);
const textSet = z.array(text).max(LIMITS.maxSetSize);

const bundleSchema = z.strictObject({
  policies: z.record(z.string(), z.string()),
  schema: z.string(),
});

const toolSpecSchema = z.strictObject({
  arguments: z.record(
    z.string(),
    z.strictObject({
      type: z.enum(ARGUMENT_TYPES),
      required: z.boolean().exactOptional(),
    }),
  ),
  server: text,
  sensitivity: text,
  description: z
    .string()
    .min(1)
    .max(LIMITS.maxDescriptionLength)
    .refine(isSafeText)
    .exactOptional(),
});

const vocabularySchema = z
  .record(z.string().regex(TOOL_NAME_PATTERN), toolSpecSchema)
  .refine((tools) => Object.keys(tools).length <= LIMITS.maxTools);

const inFlightSchema = z.int().min(1).max(100_000);
const queueSchema = z.int().min(0).max(1_000_000);

const concurrencyConfigSchema = z.strictObject({
  maxInFlight: inFlightSchema.exactOptional(),
  maxQueue: queueSchema.exactOptional(),
});

const limitersSchema = z.strictObject({
  toolsCall: concurrencyConfigSchema.exactOptional(),
  toolsList: concurrencyConfigSchema.exactOptional(),
});

const principalSchema = z.strictObject({
  agent: z.strictObject({ id: text, labels: textSet }),
  user: z.strictObject({ id: text, roles: textSet, branch: text }).exactOptional(),
  requestContext: z.strictObject({
    branch: text,
    hour: z.int().min(0).max(23),
    dataClass: z.enum(DATA_CLASSES),
  }),
});

const decisionSchema = z.object({
  decision: z.enum(["allow", "deny"]),
  reasons: z.array(z.string().min(1).max(LIMITS.maxReasonLength)).max(LIMITS.maxReasons),
  errors: z.array(z.unknown()).max(LIMITS.maxDiagnostics),
});

const upstreamResultSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("ok"),
    content: z
      .array(z.strictObject({ type: z.literal("text"), text: z.string() }))
      .max(LIMITS.maxContentItems)
      .refine(
        (items) =>
          items.reduce((total, item) => total + item.text.length, 0) <= LIMITS.maxContentLength,
      ),
  }),
  z.strictObject({ kind: z.literal("error"), message: z.string() }),
]);

function uniqueArray<T extends string | number | boolean>(
  item: z.ZodType<T>,
): z.ZodType<readonly T[]> {
  return z
    .array(item)
    .max(LIMITS.maxSetSize)
    .refine((values) => new Set(values).size === values.length);
}

const ARGUMENT_VALUE_SCHEMA: Readonly<Record<ArgumentType, z.ZodType<ArgumentValue>>> = {
  string: z.string().max(LIMITS.maxStringLength),
  long: z.int(),
  boolean: z.boolean(),
  "set<string>": uniqueArray(z.string().max(LIMITS.maxStringLength)),
  "set<long>": uniqueArray(z.int()),
  "set<boolean>": uniqueArray(z.boolean()),
};

const STRING_JSON_SCHEMA = { type: "string", maxLength: LIMITS.maxStringLength } as const;
const LONG_JSON_SCHEMA = {
  type: "integer",
  minimum: Number.MIN_SAFE_INTEGER,
  maximum: Number.MAX_SAFE_INTEGER,
} as const;
const BOOLEAN_JSON_SCHEMA = { type: "boolean" } as const;

function setJsonSchema(items: JSONObject): JSONObject {
  return { type: "array", items, uniqueItems: true, maxItems: LIMITS.maxSetSize };
}

const ARGUMENT_JSON_SCHEMA: Readonly<Record<ArgumentType, JSONObject>> = {
  string: STRING_JSON_SCHEMA,
  long: LONG_JSON_SCHEMA,
  boolean: BOOLEAN_JSON_SCHEMA,
  "set<string>": setJsonSchema(STRING_JSON_SCHEMA),
  "set<long>": setJsonSchema(LONG_JSON_SCHEMA),
  "set<boolean>": setJsonSchema(BOOLEAN_JSON_SCHEMA),
};

// --- Helpers ------------------------------------------------------------------------------

function compareCodeUnits(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
  }
  return value;
}

function hasMethod(port: unknown, method: string): boolean {
  if (typeof port !== "object" || port === null) {
    return false;
  }
  const candidate: unknown = Reflect.get(port, method);
  return typeof candidate === "function";
}

/** Snapshot + schema; `undefined` on every mismatch. Never throws. */
function parsePlain<T>(schema: z.ZodType<T>, input: unknown): T | undefined {
  const snapshot = snapshotPlainData(input);
  if (!snapshot.ok) {
    return undefined;
  }
  const parsed = schema.safeParse(snapshot.value);
  return parsed.success ? parsed.data : undefined;
}

/** SHA-256 of the canonical JSON of validated arguments (keys in code-unit order). */
function argumentsDigest(args: Readonly<Record<string, ArgumentValue>>): string {
  const canonical = Object.keys(args)
    .sort(compareCodeUnits)
    .map((key) => [key, args[key]]);
  return createHash("sha256")
    .update(JSON.stringify(Object.fromEntries(canonical)))
    .digest("hex");
}

function failure(text: ResponseText): CallToolResult {
  return { content: [{ type: "text", text }], isError: true };
}

/** Last resort when the sink fails: one JSON line, without the sink's error. */
function writeAuditFallback(event: AuditEvent): void {
  try {
    const line = JSON.stringify({
      audit_fallback: true,
      ...event,
      timestamp: event.timestamp.toISOString(),
    });
    process.stderr.write(`${line}\n`);
  } catch {
    // Nothing is left to fall back to; the request is denied regardless.
  }
}

// --- Prepared vocabulary ------------------------------------------------------------------

type ToolArguments = Readonly<Record<string, ArgumentValue>>;

type PreparedTool = {
  readonly name: string;
  readonly spec: ToolSpec;
  readonly definition: () => Tool;
  /** Snapshot + per-argument zod; a frozen null-prototype record, or `undefined`. */
  readonly parseArguments: (input: unknown) => ToolArguments | undefined;
};

function prepareTool(name: string, spec: ToolSpec): PreparedTool {
  const declarations = new Map<string, ArgumentSpec>(Object.entries(spec.arguments));
  const names = [...declarations.keys()].sort(compareCodeUnits);
  const required = names.filter((argument) => declarations.get(argument)?.required === true);

  const parseArguments = (input: unknown): ToolArguments | undefined => {
    const snapshot = snapshotPlainData(input);
    if (!snapshot.ok) {
      return undefined;
    }
    const raw = snapshot.value;
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      return undefined;
    }
    const entries = Object.entries(raw);
    if (entries.length > LIMITS.maxArguments) {
      return undefined;
    }
    const parsed: Record<string, ArgumentValue> = {};
    Object.setPrototypeOf(parsed, null);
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
    if (required.some((argument) => !Object.hasOwn(parsed, argument))) {
      return undefined;
    }
    return deepFreeze(parsed);
  };

  const definition = (): Tool => {
    const properties: Record<string, JSONObject> = {};
    for (const argument of names) {
      const declaration = declarations.get(argument);
      if (declaration !== undefined) {
        properties[argument] = structuredClone(ARGUMENT_JSON_SCHEMA[declaration.type]);
      }
    }
    return {
      name,
      ...(spec.description === undefined ? {} : { description: spec.description }),
      inputSchema: {
        type: "object",
        properties,
        ...(required.length === 0 ? {} : { required: [...required] }),
        additionalProperties: false,
      },
    };
  };

  return { name, spec, definition, parseArguments };
}

// --- Config validation --------------------------------------------------------------------

type ValidatedConfig = {
  readonly bundle: ValidationBundle;
  readonly tools: ReadonlyMap<string, PreparedTool>;
  readonly pdp: PolicyEngine;
  readonly upstream: UpstreamToolExecutor;
  readonly principalResolver: PrincipalResolver;
  readonly audit: AuditSink;
  readonly upstreamTimeoutMs: number;
  readonly resolverTimeoutMs: number;
  readonly sinkTimeoutMs: number;
  readonly bounds: AdmissionBounds;
  readonly quota: QuotaGate | undefined;
  readonly metrics: MetricsRecorder;
  readonly serverName: string;
  readonly serverVersion: string;
};

type Bound = { readonly maxInFlight: number; readonly maxQueue: number };

/**
 * The resolved admission bounds. `shared` records that the caller gave the flat
 * `maxInFlight`/`maxQueue`, which mean one bound for both methods: the two then run on one
 * limiter instance, exactly as before this was configurable per method.
 */
type AdmissionBounds = {
  readonly toolsCall: Bound;
  readonly toolsList: Bound;
  readonly shared: boolean;
};

/**
 * Read once into locals. A config whose `maxInFlight` is a getter must not be able to answer
 * with a number where the conflict with `limiters` is detected and with `undefined` where the
 * bounds are built: the two shapes would both take effect and one would silently win.
 */
function admissionFieldsOf(config: PolicyEnforcedServerConfig): {
  readonly maxInFlight: unknown;
  readonly maxQueue: unknown;
  readonly limiters: unknown;
  readonly quota: unknown;
  readonly metrics: unknown;
  readonly maxRequestBudgetMs: unknown;
} {
  return {
    maxInFlight: config.maxInFlight,
    maxQueue: config.maxQueue,
    limiters: config.limiters,
    quota: config.quota,
    metrics: config.metrics,
    maxRequestBudgetMs: config.maxRequestBudgetMs,
  };
}

/** Each method falls back to its own default; the flat bound applies to both at once. */
function resolveBounds(limiters: z.infer<typeof limitersSchema>): AdmissionBounds {
  return {
    toolsCall: {
      maxInFlight: limiters.toolsCall?.maxInFlight ?? DEFAULT_MAX_IN_FLIGHT,
      maxQueue: limiters.toolsCall?.maxQueue ?? DEFAULT_MAX_QUEUE,
    },
    toolsList: {
      maxInFlight: limiters.toolsList?.maxInFlight ?? DEFAULT_LIST_MAX_IN_FLIGHT,
      maxQueue: limiters.toolsList?.maxQueue ?? DEFAULT_LIST_MAX_QUEUE,
    },
    shared: false,
  };
}

/** `undefined` takes the default; anything else must satisfy the schema. */
function parseBound(
  schema: z.ZodType<number>,
  value: unknown,
  fallback: number,
  field: ServerFactoryConfigField,
): number {
  const bound = value === undefined ? fallback : parsePlain(schema, value);
  if (bound === undefined) {
    throw new ServerFactoryError(field);
  }
  return bound;
}

function validateConfig(config: PolicyEnforcedServerConfig): ValidatedConfig {
  const raw: unknown = config;
  if (typeof raw !== "object" || raw === null) {
    throw new ServerFactoryError("config");
  }
  if (!hasMethod(config.pdp, "authorize") || !hasMethod(config.pdp, "validate")) {
    throw new ServerFactoryError("pdp");
  }
  if (!hasMethod(config.upstream, "execute")) {
    throw new ServerFactoryError("upstream");
  }
  if (!hasMethod(config.principalResolver, "resolve")) {
    throw new ServerFactoryError("principalResolver");
  }
  if (!hasMethod(config.audit, "record")) {
    throw new ServerFactoryError("audit");
  }

  const serverName = parsePlain(
    z.string().min(1).max(LIMITS.maxServerNameLength).refine(isSafeText),
    config.serverName,
  );
  if (serverName === undefined) {
    throw new ServerFactoryError("serverName");
  }
  const serverVersion = parsePlain(
    z.string().max(LIMITS.maxServerVersionLength).regex(SEMVER_PATTERN),
    config.serverVersion,
  );
  if (serverVersion === undefined) {
    throw new ServerFactoryError("serverVersion");
  }
  const upstreamTimeoutMs =
    config.upstreamTimeoutMs === undefined
      ? DEFAULT_UPSTREAM_TIMEOUT_MS
      : parsePlain(z.int().min(1_000).max(300_000), config.upstreamTimeoutMs);
  if (upstreamTimeoutMs === undefined) {
    throw new ServerFactoryError("upstreamTimeoutMs");
  }
  const resolverTimeoutMs = parseBound(
    portTimeoutSchema,
    config.resolverTimeoutMs,
    DEFAULT_RESOLVER_TIMEOUT_MS,
    "resolverTimeoutMs",
  );
  const sinkTimeoutMs = parseBound(
    portTimeoutSchema,
    config.sinkTimeoutMs,
    DEFAULT_SINK_TIMEOUT_MS,
    "sinkTimeoutMs",
  );
  const admission = admissionFieldsOf(config);
  const maxInFlight = parseBound(
    inFlightSchema,
    admission.maxInFlight,
    DEFAULT_MAX_IN_FLIGHT,
    "maxInFlight",
  );
  const maxQueue = parseBound(queueSchema, admission.maxQueue, DEFAULT_MAX_QUEUE, "maxQueue");

  // The flat bound still means one bound shared by both methods, so every caller that set it
  // keeps its behaviour. Giving both shapes says two different things about the same thing:
  // refused, rather than letting one win silently.
  const flatBound = admission.maxInFlight !== undefined || admission.maxQueue !== undefined;
  let bounds: AdmissionBounds;
  if (admission.limiters === undefined) {
    bounds = flatBound
      ? {
          toolsCall: { maxInFlight, maxQueue },
          toolsList: { maxInFlight, maxQueue },
          shared: true,
        }
      : resolveBounds({});
  } else {
    if (flatBound) {
      throw new ServerFactoryError("limiters");
    }
    const limiters = parsePlain(limitersSchema, admission.limiters);
    if (limiters === undefined) {
      throw new ServerFactoryError("limiters");
    }
    bounds = resolveBounds(limiters);
  }

  if (admission.maxRequestBudgetMs !== undefined) {
    const budget = parsePlain(z.int().min(100).max(600_000), admission.maxRequestBudgetMs);
    if (budget === undefined) {
      throw new ServerFactoryError("maxRequestBudgetMs");
    }
    // `deny()` records `deny_response` on every path, and a request can also write `authorize`
    // and one `upstream_*`: three sink writes at `sinkTimeoutMs` each, plus both other ports.
    if (resolverTimeoutMs + sinkTimeoutMs * 3 + upstreamTimeoutMs > budget) {
      throw new ServerFactoryError("request_budget");
    }
  }

  // The recorder reads `counter` once and reports a value that is not a sink by answering
  // `undefined`: the check and the call can never see two different methods.
  const metrics = createMetricsRecorder(admission.metrics);
  if (metrics === undefined) {
    throw new ServerFactoryError("metrics");
  }
  const quota = createQuotaGate(admission.quota, () => {
    throw new ServerFactoryError("quota");
  });

  const vocabulary = parsePlain(vocabularySchema, config.vocabulary);
  if (vocabulary === undefined) {
    throw new ServerFactoryError("vocabulary");
  }
  const tools = new Map<string, PreparedTool>();
  for (const [name, spec] of Object.entries(vocabulary)) {
    try {
      // Same argument-name rules as the schema the compiler rendered.
      buildAuthzSchemaV1(spec.arguments);
    } catch {
      throw new ServerFactoryError("vocabulary");
    }
    tools.set(name, prepareTool(name, deepFreeze(spec)));
  }

  const bundle = parsePlain(bundleSchema, config.bundle);
  if (bundle === undefined) {
    throw new ServerFactoryError("bundle");
  }
  let validation: unknown;
  try {
    validation = config.pdp.validate(bundle);
  } catch {
    throw new ServerFactoryError("bundle");
  }
  if (parsePlain(z.object({ valid: z.literal(true) }), validation) === undefined) {
    throw new ServerFactoryError("bundle");
  }

  // Last, because the manifest binds the bundle this server will enforce and the tools it will
  // serve: both must already be the validated ones, and a bundle the PDP rejects is no bundle.
  const manifestFields = manifestFieldsOf(config);
  const manifestField = missingManifestField(manifestFields);
  if (manifestField !== undefined) {
    throw new ServerFactoryError(manifestField);
  }
  if (manifestFields.manifest !== undefined) {
    const mismatch = validateManifestBinding({
      manifest: manifestFields.manifest,
      verifier: manifestFields.manifestVerifier,
      irHash: manifestFields.irHash,
      bundle,
      toolArguments: new Map(
        [...tools].map(([name, prepared]) => [name, prepared.spec.arguments] as const),
      ),
      upstreamBindings: manifestFields.upstreamBindings,
    });
    if (mismatch !== undefined) {
      throw new ServerFactoryError("manifest", mismatch);
    }
  }

  return {
    bundle: deepFreeze(bundle),
    tools,
    pdp: config.pdp,
    upstream: config.upstream,
    principalResolver: config.principalResolver,
    audit: config.audit,
    upstreamTimeoutMs,
    resolverTimeoutMs,
    sinkTimeoutMs,
    bounds,
    quota,
    metrics,
    serverName,
    serverVersion,
  };
}

// --- Request handling ---------------------------------------------------------------------

type RequestScope = {
  readonly requestId: string;
  /** Audit-safe: the requested name if it matches the tool-name rule, else "[invalid]". */
  readonly toolName: string;
  /** Aborted when the client cancels the request (`notifications/cancelled`). */
  readonly cancel: AbortSignal;
  auditFailed: boolean;
};

type UpstreamOutcome =
  | { readonly ok: true; readonly content: readonly McpContentItem[] }
  | { readonly ok: false; readonly code: UpstreamErrorCode };

function createHandlers(config: ValidatedConfig) {
  const { audit, pdp, upstream, principalResolver, tools, bundle, metrics, quota } = config;
  const visibleTo = buildToolVisibility(bundle.policies, [...tools.keys()]);

  /**
   * A sink that rejects, throws or does not settle within `sinkTimeoutMs` fails the record the
   * same way: the request ends in a deny and the event goes to the stderr fallback line.
   */
  async function record(scope: RequestScope, event: AuditEvent): Promise<boolean> {
    deepFreeze(event);
    const outcome = await withDeadline(() => audit.record(event), {
      timeoutMs: config.sinkTimeoutMs,
    });
    if (outcome.ok) {
      return true;
    }
    scope.auditFailed = true;
    writeAuditFallback(event);
    return false;
  }

  /** A resolver that fails, answers badly or misses `resolverTimeoutMs` yields no principal. */
  async function resolvePrincipal(
    transportContext: unknown,
  ): Promise<ResolvedPrincipal | undefined> {
    const outcome = await withDeadline(
      (signal) => principalResolver.resolve({ transportContext, signal }),
      { timeoutMs: config.resolverTimeoutMs },
    );
    if (!outcome.ok) {
      return undefined;
    }
    const resolved: unknown = outcome.value;
    return parsePlain(principalSchema, resolved);
  }

  /** Every denial is recorded as `deny_response`; an audit failure always ends in `denied`. */
  async function deny(scope: RequestScope, text: ResponseText): Promise<CallToolResult> {
    await record(scope, {
      kind: "deny_response",
      requestId: scope.requestId,
      toolName: scope.toolName,
      timestamp: new Date(),
    });
    return failure(scope.auditFailed ? RESPONSE_TEXT.denied : text);
  }

  /** Who acted, for every `authorize` record. */
  function principalFields(principal: ResolvedPrincipal) {
    return {
      agentId: principal.agent.id,
      ...(principal.user === undefined ? {} : { onBehalfOf: principal.user.id }),
    };
  }

  async function denyBeforePdp(
    scope: RequestScope,
    principal: ResolvedPrincipal,
    code: AuthorizeDenyCode,
  ): Promise<CallToolResult> {
    await record(scope, {
      kind: "authorize",
      requestId: scope.requestId,
      toolName: scope.toolName,
      decision: "deny",
      reasons: [],
      code,
      ...principalFields(principal),
      timestamp: new Date(),
    });
    return deny(scope, RESPONSE_TEXT.denied);
  }

  async function recordUpstreamError(scope: RequestScope, code: UpstreamErrorCode): Promise<void> {
    metrics.upstream(code);
    await record(scope, {
      kind: "upstream_error",
      requestId: scope.requestId,
      toolName: scope.toolName,
      code,
      timestamp: new Date(),
    });
  }

  function evaluate(
    principal: ResolvedPrincipal,
    tool: PreparedTool,
    args: ToolArguments,
  ): z.infer<typeof decisionSchema> | undefined {
    const { agent, user, requestContext } = principal;
    const request: AuthzRequest = {
      principal: { type: "Agent", id: agent.id },
      action: "invokeTool",
      resource: { type: "Tool", id: tool.name },
      context: {
        branch: requestContext.branch,
        hour: requestContext.hour,
        dataClass: requestContext.dataClass,
        arguments: args,
        ...(user === undefined ? {} : { onBehalfOf: { type: "User", id: user.id } }),
      },
    };
    const entities: Entity[] = [
      { uid: { type: "Agent", id: agent.id }, attrs: { labels: agent.labels } },
      ...(user === undefined
        ? []
        : [
            {
              uid: { type: "User", id: user.id },
              attrs: { roles: user.roles, branch: user.branch },
            } satisfies Entity,
          ]),
      {
        uid: { type: "Tool", id: tool.name },
        attrs: { server: tool.spec.server, sensitivity: tool.spec.sensitivity },
      },
    ];
    let decision: AuthzDecision;
    try {
      decision = pdp.authorize(request, { ...bundle, entities });
    } catch {
      return undefined;
    }
    return parsePlain(decisionSchema, decision);
  }

  /**
   * Hard timeout and client cancellation: a late upstream answer is ignored, and the signal is
   * always aborted when this returns.
   */
  async function runUpstream(
    scope: RequestScope,
    tool: PreparedTool,
    args: ToolArguments,
  ): Promise<UpstreamOutcome> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onCancel: (() => void) | undefined;
    const timeout = new Promise<UpstreamOutcome>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve({ ok: false, code: "upstream_timeout" });
      }, config.upstreamTimeoutMs);
    });
    const cancelled = new Promise<UpstreamOutcome>((resolve) => {
      onCancel = () => {
        controller.abort();
        resolve({ ok: false, code: "request_cancelled" });
      };
      scope.cancel.addEventListener("abort", onCancel, { once: true });
    });
    const call = (async (): Promise<UpstreamOutcome> => {
      try {
        const result: unknown = await upstream.execute({
          toolName: tool.name,
          arguments: args,
          requestId: scope.requestId,
          signal: controller.signal,
        });
        const parsed = parsePlain(upstreamResultSchema, result);
        if (parsed === undefined) {
          return { ok: false, code: "upstream_invalid_result" };
        }
        return parsed.kind === "ok"
          ? { ok: true, content: parsed.content }
          : { ok: false, code: "upstream_reported_error" };
      } catch {
        return { ok: false, code: "upstream_failed" };
      }
    })();
    try {
      return await Promise.race([call, timeout, cancelled]);
    } finally {
      clearTimeout(timer);
      if (onCancel !== undefined) {
        scope.cancel.removeEventListener("abort", onCancel);
      }
      controller.abort();
    }
  }

  /** Reached only with an explicit, error-free allow whose `authorize` record was accepted. */
  async function executeAllowed(
    scope: RequestScope,
    tool: PreparedTool,
    args: ToolArguments,
  ): Promise<CallToolResult> {
    const outcome = await runUpstream(scope, tool, args);
    if (!outcome.ok) {
      await recordUpstreamError(scope, outcome.code);
      return scope.auditFailed
        ? deny(scope, RESPONSE_TEXT.denied)
        : failure(RESPONSE_TEXT.executionFailed);
    }
    metrics.upstream("ok");
    const recorded = await record(scope, {
      kind: "upstream_ok",
      requestId: scope.requestId,
      toolName: scope.toolName,
      timestamp: new Date(),
    });
    if (!recorded) {
      return deny(scope, RESPONSE_TEXT.denied);
    }
    return { content: outcome.content.map((item) => ({ type: "text", text: item.text })) };
  }

  async function authorizeAndExecute(
    scope: RequestScope,
    requestedName: unknown,
    requestedArguments: unknown,
    transportContext: unknown,
  ): Promise<CallToolResult> {
    const principal = await resolvePrincipal(transportContext);
    if (principal === undefined) {
      await recordUpstreamError(scope, "principal_resolve_failed");
      return deny(scope, RESPONSE_TEXT.checkFailed);
    }

    // Domain 15: the principal is now known and trusted, so its own budget is charged before
    // the PDP and the upstream are spent on it. The answer is the resolver's fixed text, so a
    // caller cannot tell a throttled request from a failed identification.
    if (quota !== undefined && !quota.admit(principal.agent.id)) {
      metrics.rejected("tools/call", "quota_exceeded");
      await recordUpstreamError(scope, "resource_exhausted");
      return deny(scope, RESPONSE_TEXT.checkFailed);
    }

    const tool = typeof requestedName === "string" ? tools.get(requestedName) : undefined;
    if (tool === undefined) {
      return denyBeforePdp(scope, principal, "unknown_tool");
    }

    const args = tool.parseArguments(requestedArguments ?? {});
    if (args === undefined) {
      return denyBeforePdp(scope, principal, "invalid_arguments");
    }

    const decision = evaluate(principal, tool, args);
    if (decision === undefined) {
      await recordUpstreamError(scope, "pdp_failed");
      return deny(scope, RESPONSE_TEXT.denied);
    }

    // An allow must be explicit, error-free and justified by at least one policy id.
    const failClosed =
      decision.errors.length > 0 ||
      (decision.decision === "allow" && decision.reasons.length === 0);
    const allowed = decision.decision === "allow" && !failClosed;
    const recorded = await record(scope, {
      kind: "authorize",
      requestId: scope.requestId,
      toolName: scope.toolName,
      decision: allowed ? "allow" : "deny",
      reasons: [...decision.reasons],
      ...(failClosed ? { code: "fail_closed" as const } : {}),
      ...principalFields(principal),
      argumentsDigest: argumentsDigest(args),
      timestamp: new Date(),
    });
    if (!allowed || !recorded) {
      return deny(scope, RESPONSE_TEXT.denied);
    }
    if (scope.cancel.aborted) {
      await recordUpstreamError(scope, "request_cancelled");
      return deny(scope, RESPONSE_TEXT.denied);
    }
    return executeAllowed(scope, tool, args);
  }

  /** `tools/call`. Never throws: an unexpected failure is an audited deny. */
  async function callTool(
    requestedName: unknown,
    requestedArguments: unknown,
    transportContext: unknown,
    cancel: AbortSignal,
  ): Promise<CallToolResult> {
    const scope: RequestScope = {
      requestId: randomUUID(),
      toolName:
        typeof requestedName === "string" && TOOL_NAME_PATTERN.test(requestedName)
          ? requestedName
          : "[invalid]",
      cancel,
      auditFailed: false,
    };
    try {
      return await authorizeAndExecute(scope, requestedName, requestedArguments, transportContext);
    } catch {
      await recordUpstreamError(scope, "internal_error");
      return deny(scope, RESPONSE_TEXT.denied);
    }
  }

  /** `tools/list`. Never throws; an unidentified caller sees no tools. */
  async function listTools(transportContext: unknown): Promise<ListToolsResult> {
    try {
      const principal = await resolvePrincipal(transportContext);
      if (principal === undefined) {
        return { tools: [] };
      }
      const listed: Tool[] = [];
      for (const name of visibleTo(principal.agent)) {
        const tool = tools.get(name);
        if (tool !== undefined) {
          listed.push(tool.definition());
        }
      }
      return { tools: listed };
    } catch {
      return { tools: [] };
    }
  }

  return { callTool, listTools };
}

// --- Factory ------------------------------------------------------------------------------

/**
 * Builds an MCP server that enforces `config.bundle` on every `tools/call`. Throws
 * `ServerFactoryError` on an invalid config (including a bundle the PDP does not validate).
 * Only `tools/list` and `tools/call` are served; the SDK's built-in tool handlers are not used
 * because their errors name unknown tools.
 */
export function createPolicyEnforcedMcpServer(config: PolicyEnforcedServerConfig): McpServer {
  const validated = validateConfig(config);
  const { callTool, listTools } = createHandlers(validated);

  // An admission bound per method: `maxInFlight` requests run, `maxQueue` wait in arrival order,
  // the rest are turned away at once. A request turned away, or cancelled by its client while
  // waiting, was never admitted: no request id, no resolver, no PDP, no audit record. The flat
  // `maxInFlight`/`maxQueue` mean one bound for both methods, and then both run on the same
  // limiter instance, so such a deployment behaves exactly as it did before.
  const { bounds, metrics } = validated;
  const callLimiter = createConcurrencyLimiter(bounds.toolsCall);
  const listLimiter = bounds.shared ? callLimiter : createConcurrencyLimiter(bounds.toolsList);

  /** Counts what was admitted and how many are in flight, around the work itself. */
  const admit = async <T>(
    limiter: ConcurrencyLimiter,
    method: MetricMethod,
    work: () => Promise<T>,
  ): Promise<LimitOutcome<T>> =>
    limiter.run(async () => {
      metrics.admitted(method);
      metrics.enter(method);
      try {
        return await work();
      } finally {
        metrics.leave(method);
      }
    });

  const mcp = new McpServer({ name: validated.serverName, version: validated.serverVersion });
  mcp.server.registerCapabilities({ tools: {} });
  mcp.server.setRequestHandler("tools/list", async (_request, ctx) => {
    const admitted = await admit(listLimiter, "tools/list", () => listTools(ctx));
    if (admitted.ok) {
      return admitted.value;
    }
    if (admitted.reason === "queue_overflow") {
      metrics.rejected("tools/list", "queue_overflow");
    }
    return { tools: [] };
  });
  mcp.server.setRequestHandler("tools/call", async (request, ctx) => {
    const admitted = await admit(callLimiter, "tools/call", async () =>
      ctx.mcpReq.signal.aborted
        ? failure(RESPONSE_TEXT.denied)
        : callTool(request.params.name, request.params.arguments, ctx, ctx.mcpReq.signal),
    );
    if (admitted.ok) {
      return admitted.value;
    }
    if (admitted.reason === "queue_overflow") {
      metrics.rejected("tools/call", "queue_overflow");
    }
    return failure(RESPONSE_TEXT.checkFailed);
  });
  return mcp;
}
