import type { QuotaConfig } from "@mcpshield/pep/primitives";
import type { SignedToolManifest } from "@mcpshield/security-ir";

import type { ManifestVerifier, UpstreamBindings } from "./tool-manifest-binding";
import type {
  DataClass,
  PolicyEngine,
  ToolArgumentsSpec,
  ValidationBundle,
} from "@mcpshield/policy-engine";

/**
 * Public contract of the server factory: a compiled policy bundle plus three ports become an
 * MCP server whose every `tools/call` passes the PDP and the audit sink before the upstream
 * implementation runs. Responses never describe the policy.
 */

// --- Vocabulary ---------------------------------------------------------------------------

export type ToolSpec = {
  /** The declarations the compiler used (`CompilerContext.tools[].arguments`). */
  readonly arguments: ToolArgumentsSpec;
  /** Attributes of the `Tool` entity of authorization model v1. */
  readonly server: string;
  readonly sensitivity: string;
  /** Shown in `tools/list`. */
  readonly description?: string;
};

/** Tool name -> specification. The only tools the server knows; everything else is denied. */
export type ToolVocabulary = Readonly<Record<string, ToolSpec>>;

// --- Ports --------------------------------------------------------------------------------

/** Text content only in v1. */
export type McpContentItem = { readonly type: "text"; readonly text: string };

export type UpstreamToolResult =
  | { readonly kind: "ok"; readonly content: readonly McpContentItem[] }
  /** `message` never leaves the server: neither the caller nor the audit sink receives it. */
  | { readonly kind: "error"; readonly message: string };

/** The real tool implementation. Reached only after an explicit allow that was audited. */
export type UpstreamToolExecutor = {
  execute(input: {
    readonly toolName: string;
    /** The same frozen snapshot the PDP evaluated. */
    readonly arguments: Readonly<Record<string, unknown>>;
    readonly requestId: string;
    /** Aborted when `upstreamTimeoutMs` elapses. */
    readonly signal: AbortSignal;
  }): Promise<UpstreamToolResult>;
};

export type AgentPrincipal = { readonly id: string; readonly labels: readonly string[] };

export type UserPrincipal = {
  readonly id: string;
  readonly roles: readonly string[];
  readonly branch: string;
};

/**
 * Becomes `context.*` of the PDP request; `arguments` and `onBehalfOf` are set by the factory.
 * Policies key on these values (e.g. a `forbid` on `dataClass`), so the resolver must derive
 * them from trusted server-side state (directory, session, tool binding), never from fields
 * the calling agent controls.
 */
export type RequestContext = {
  readonly branch: string;
  /** Hour of day, 0..23. The factory never reads the clock for decisions. */
  readonly hour: number;
  readonly dataClass: DataClass;
};

export type ResolvedPrincipal = {
  readonly agent: AgentPrincipal;
  /** The human on whose behalf the agent acts (`context.onBehalfOf`). */
  readonly user?: UserPrincipal;
  readonly requestContext: RequestContext;
};

/**
 * Identifies the caller from transport-authenticated data. Its output is snapshotted and
 * parsed: invalid output is a deny. A resolver that does not answer within `resolverTimeoutMs`
 * is treated exactly like one that failed: the request is denied before it reaches the PDP.
 */
export type PrincipalResolver = {
  resolve(input: {
    /** The request context the MCP SDK hands to the handler (`ServerContext`). */
    readonly transportContext: unknown;
    /**
     * Aborted when `resolverTimeoutMs` elapses and, like the upstream's signal, once the call has
     * settled; a late answer is ignored. Abort listeners must not throw (Node reports a throwing
     * listener as an uncaught exception).
     */
    readonly signal: AbortSignal;
  }): Promise<ResolvedPrincipal>;
};

export type AuthorizeDenyCode = "unknown_tool" | "invalid_arguments" | "fail_closed";

export type UpstreamErrorCode =
  | "principal_resolve_failed"
  | "pdp_failed"
  | "upstream_failed"
  | "upstream_timeout"
  | "upstream_reported_error"
  | "upstream_invalid_result"
  /** The client cancelled the request before or while the upstream ran. */
  | "request_cancelled"
  /** The per-principal quota granted nothing for this request. */
  | "resource_exhausted"
  | "internal_error";

export type AuditEvent =
  | {
      readonly kind: "authorize";
      readonly requestId: string;
      readonly toolName: string;
      readonly decision: "allow" | "deny";
      /** Policy ids from the PDP; empty for deny-by-default and pre-PDP denials. */
      readonly reasons: readonly string[];
      /** Set on denials not decided by policy: before the PDP, or a fail-closed PDP answer. */
      readonly code?: AuthorizeDenyCode;
      /** Who: the resolved agent, and the user it acts for, when there is one. */
      readonly agentId: string;
      readonly onBehalfOf?: string;
      /**
       * What: SHA-256 (hex) of the canonical JSON of the validated arguments (keys in code-unit
       * order), the same object the PDP evaluated. Absent when the arguments were rejected.
       */
      readonly argumentsDigest?: string;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "upstream_ok";
      readonly requestId: string;
      readonly toolName: string;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "upstream_error";
      readonly requestId: string;
      readonly toolName: string;
      readonly code: UpstreamErrorCode;
      readonly timestamp: Date;
    }
  | {
      readonly kind: "deny_response";
      readonly requestId: string;
      readonly toolName: string;
      readonly timestamp: Date;
    };

/**
 * A rejected or thrown `record` turns the request into a deny, and so does a `record` that does
 * not settle within `sinkTimeoutMs`. Events arrive frozen. The upstream is never reached before
 * the `authorize` record is accepted.
 */
export type AuditSink = {
  record(event: AuditEvent): Promise<void>;
};

// --- Admission, quota and metrics ---------------------------------------------------------

/** The admission bound of one method. Each field falls back to that method's default. */
export type ConcurrencyConfig = {
  /** Requests served at once. Integer, 1..100000. */
  readonly maxInFlight?: number;
  /** Requests waiting for a slot, in arrival order. Integer, 0..1000000. */
  readonly maxQueue?: number;
};

/**
 * Separate bounds, so a flood of cheap `tools/list` cannot push `tools/call` out of the queue.
 * Giving this together with the flat `maxInFlight`/`maxQueue` is an ambiguous config and is
 * refused; the flat fields keep their meaning of one bound shared by both methods.
 */
export type LimitersConfig = {
  readonly toolsCall?: ConcurrencyConfig;
  readonly toolsList?: ConcurrencyConfig;
};

/** The per-principal token bucket of `@mcpshield/pep`, keyed by the resolved `agent.id`. */
export type { QuotaConfig };

/**
 * Where the server reports what it admitted, turned away and executed. Values are fixed codes
 * and method names only: no policy text, no argument and no principal ever reaches a label. A
 * sink that throws is dropped for the life of the server after one stderr line; counters are
 * lost, the server is not.
 */
export type MetricsSink = {
  counter(name: string, labels: Readonly<Record<string, string>>, delta: number): void;
};

// --- Config -------------------------------------------------------------------------------

export type PolicyEnforcedServerConfig = {
  /** `{ policies, schema }` of a compiled `CompileResult`; must pass `pdp.validate`. */
  readonly bundle: ValidationBundle;
  readonly vocabulary: ToolVocabulary;
  /** An engine from `createPolicyEngine()`. */
  readonly pdp: PolicyEngine;
  readonly upstream: UpstreamToolExecutor;
  readonly principalResolver: PrincipalResolver;
  readonly audit: AuditSink;
  /** Integer, 1000..300000; default 30000. */
  readonly upstreamTimeoutMs?: number;
  /** Deadline of one `principalResolver.resolve` call. Integer, 100..300000; default 30000. */
  readonly resolverTimeoutMs?: number;
  /** Deadline of one `audit.record` call. Integer, 100..300000; default 30000. */
  readonly sinkTimeoutMs?: number;
  /**
   * Requests served at once, as ONE bound shared by `tools/call` and `tools/list`. Integer,
   * 1..100000. Leaving both this and `limiters` out gives the two methods separate bounds.
   */
  readonly maxInFlight?: number;
  /**
   * Requests waiting for a slot, in arrival order; beyond it a request is turned away at once
   * with the fixed check-failed answer and is not audited. Integer, 0..1000000. Shared with
   * `maxInFlight`.
   */
  readonly maxQueue?: number;
  /**
   * Separate admission bounds per method; defaults `tools/call` 256/1024 and `tools/list` 64/256.
   * Mutually exclusive with the flat `maxInFlight`/`maxQueue`.
   */
  readonly limiters?: LimitersConfig;
  /**
   * Domain 15. Tokens one resolved `agent.id` may spend. Checked after the resolver and before
   * the PDP, so it bounds what one agent can cost the PDP and the upstream — the expensive half
   * of a request. It does **not** protect the admission bound or the audit sink: the identity is
   * only known inside an admitted slot, so a throttled agent still holds its slot, still costs
   * one resolver call, and still writes two audit events. The key is the agent, not the user it
   * acts for, so every user of one agent shares its bucket. A request that gets no token is an
   * audited deny with the same fixed answer as a resolver failure.
   */
  readonly quota?: QuotaConfig;
  /** Where admission, rejection and upstream outcomes are counted. Optional; no sink, no counts. */
  readonly metrics?: MetricsSink;
  /**
   * The largest total a single request may be allowed to spend on its ports, ms (100..600000).
   * Checked once, at construction: `resolverTimeoutMs + sinkTimeoutMs * 3 + upstreamTimeoutMs`
   * must fit, because `deny()` records `deny_response` on every path and a request can cost up
   * to three sink writes. A config that does not fit stops the server instead of degrading into
   * minutes-long requests. It covers the port deadlines only: time spent waiting for an
   * admission slot and the PDP's own `authorizeTimeoutMs` are not in the sum. Left out, nothing
   * is checked.
   */
  readonly maxRequestBudgetMs?: number;
  /**
   * Domain 06. A signed tool manifest (`@mcpshield/security-ir`, sealed by `@mcpshield/evidence`)
   * naming the upstream implementation behind every tool. Optional; when it is given, so are
   * `manifestVerifier`, `irHash` and `upstreamBindings`, and a manifest that does not bind to this
   * server stops construction rather than denying calls.
   */
  readonly manifest?: SignedToolManifest;
  readonly manifestVerifier?: ManifestVerifier;
  /** `contentId("ir", ir)` of the policy this bundle was compiled from. */
  readonly irHash?: string;
  /** Which upstream implementation is wired in behind each tool of `vocabulary`. */
  readonly upstreamBindings?: UpstreamBindings;
  /** `serverInfo.name` of `initialize`. */
  readonly serverName: string;
  /** `serverInfo.version` of `initialize`; SemVer 2.0. */
  readonly serverVersion: string;
};
