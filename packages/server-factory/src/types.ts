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
  /** Requests served at once (`tools/call` and `tools/list`). Integer, 1..100000; default 256. */
  readonly maxInFlight?: number;
  /**
   * Requests waiting for a slot, in arrival order; beyond it a request is turned away at once
   * with the fixed check-failed answer and is not audited. Integer, 0..1000000; default 1024.
   */
  readonly maxQueue?: number;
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
