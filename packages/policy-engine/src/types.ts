/**
 * Public, engine-neutral contract of the mcpshield Policy Decision Point.
 * Mirrors the authorization model v1 (see schema-v1.ts). No Cedar types appear here:
 * consumers (policy-compiler, pep) depend only on these shapes.
 */

// --- Entity references -------------------------------------------------------

export type AgentRef = { readonly type: "Agent"; readonly id: string };
export type UserRef = { readonly type: "User"; readonly id: string };
export type ToolRef = { readonly type: "Tool"; readonly id: string };
export type DataResourceRef = { readonly type: "DataResource"; readonly id: string };
export type EntityRef = AgentRef | UserRef | ToolRef | DataResourceRef;

export type DataClass = "public" | "internal" | "pii" | "banking_secrecy";

// --- Entities (mirror of the v1 schema entity shapes) ------------------------

/** AI agent acting as the principal. */
export type AgentEntity = {
  readonly uid: AgentRef;
  readonly attrs: { readonly labels: readonly string[] };
};

/** Human on whose behalf the agent acts. */
export type UserEntity = {
  readonly uid: UserRef;
  readonly attrs: { readonly roles: readonly string[]; readonly branch: string };
};

/** MCP tool: resource of `invokeTool`. */
export type ToolEntity = {
  readonly uid: ToolRef;
  readonly attrs: { readonly server: string; readonly sensitivity: string };
};

/** Data: resource of `readData` / `writeData`. */
export type DataResourceEntity = {
  readonly uid: DataResourceRef;
  readonly attrs: { readonly dataClass: DataClass; readonly branch: string };
};

export type Entity = AgentEntity | UserEntity | ToolEntity | DataResourceEntity;

/** All entities known for one decision. UIDs must be unique. */
export type EntityStore = readonly Entity[];

// --- Request -----------------------------------------------------------------

/** Tool-call argument value. Numbers must be safe integers (no floats). */
export type ArgumentValue =
  string | number | boolean | readonly string[] | readonly number[] | readonly boolean[];

export type AuthzContext = {
  readonly onBehalfOf?: UserRef;
  readonly branch: string;
  /** Hour of day, 0..23, supplied by the caller. The engine never reads the system clock. */
  readonly hour: number;
  readonly dataClass: DataClass;
  /** Must match the argument declarations of the schema (closed record). */
  readonly arguments: Readonly<Record<string, ArgumentValue>>;
};

export type AuthzAction = "invokeTool" | "readData" | "writeData";

export type AuthzRequest =
  | {
      readonly principal: AgentRef;
      readonly action: "invokeTool";
      readonly resource: ToolRef;
      readonly context: AuthzContext;
    }
  | {
      readonly principal: AgentRef;
      readonly action: "readData" | "writeData";
      readonly resource: DataResourceRef;
      readonly context: AuthzContext;
    };

// --- Bundles -----------------------------------------------------------------

/** Policy id -> source text of exactly one static policy. */
export type PolicySet = Readonly<Record<string, string>>;

export type ValidationBundle = {
  readonly policies: PolicySet;
  /** Schema source text, e.g. produced by buildAuthzSchemaV1(). */
  readonly schema: string;
};

export type AuthorizationBundle = ValidationBundle & {
  readonly entities: EntityStore;
};

// --- Results -----------------------------------------------------------------

export type DiagnosticCode =
  | "invalid_request"
  | "invalid_bundle"
  | "duplicate_entity"
  | "unknown_entity"
  | "schema_error"
  | "policy_parse_error"
  | "policy_too_complex"
  | "policy_validation_error"
  | "policy_warning"
  | "request_error"
  | "evaluation_error"
  | "engine_error";

/**
 * Operator-facing diagnostic. Messages never contain request, context or entity values;
 * only schema/policy diagnostics carry the engine's message about the author-supplied text.
 * Do not return diagnostics to the calling agent.
 */
export type Diagnostic = {
  readonly code: DiagnosticCode;
  readonly severity: "error" | "warning";
  readonly message: string;
  readonly policyId?: string;
  readonly path?: string;
};

export type AuthzDecision = {
  readonly decision: "allow" | "deny";
  /** Sorted ids of the policies that determined the decision; empty on deny-by-default and fail-closed deny. */
  readonly reasons: readonly string[];
  /** Non-empty only on fail-closed deny. */
  readonly errors: readonly Diagnostic[];
};

export type ValidationResult = {
  readonly valid: boolean;
  readonly errors: readonly Diagnostic[];
  readonly warnings: readonly Diagnostic[];
};

/** Identifies the evaluating engine build, for the evidence trail. */
export type EngineInfo = {
  readonly backend: "cedar";
  readonly backendVersion: string;
  readonly languageVersion: string;
};

export type PolicyEngine = {
  readonly info: EngineInfo;
  /** Never throws. Anything other than an explicit, error-free allow is a deny. */
  readonly authorize: (request: AuthzRequest, bundle: AuthorizationBundle) => AuthzDecision;
  /** Never throws. Strict static validation of policies against the schema. */
  readonly validate: (bundle: ValidationBundle) => ValidationResult;
};

// --- Schema builder spec -----------------------------------------------------

export type ArgumentType =
  "string" | "long" | "boolean" | "set<string>" | "set<long>" | "set<boolean>";

export type ArgumentSpec = {
  readonly type: ArgumentType;
  /** Defaults to false: optional arguments must be guarded with `has` in policies. */
  readonly required?: boolean;
};

/** Argument name -> declaration. Rendered into the closed `ToolArguments` record. */
export type ToolArgumentsSpec = Readonly<Record<string, ArgumentSpec>>;
