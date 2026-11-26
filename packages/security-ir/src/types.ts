import type { ValidationBundle } from "@mcpshield/policy-engine";

/**
 * Security IR v1: one backend-agnostic model of a security requirement. It speaks about
 * semantic facts (who acts, for whom, on what data, when), never about the syntax or paths of a
 * backend. Every layer (Cedar, database, network, data flow) is a lowering of the same IR, and
 * the cross-layer check proves each layer is the IR's projection onto it.
 */

// --- Declarations ---------------------------------------------------------------------------

export type DataClassId = "public" | "internal" | "pii" | "banking_secrecy";

export type IRArgumentType =
  "string" | "long" | "boolean" | "set<string>" | "set<long>" | "set<boolean>";

/** Who can be named by a rule: agents by label, the humans they act for by role. */
export type SubjectDecl =
  | { readonly kind: "agent_label"; readonly id: string }
  | { readonly kind: "user_role"; readonly id: string };

export type ArgumentDecl = {
  readonly name: string;
  readonly type: IRArgumentType;
  readonly required: boolean;
};

export type DataOperation = "read" | "write" | "delete";

/** What a tool does to governed data. Layers that see data (the database) use it. */
export type DataEffect = {
  readonly dataset: string;
  readonly operation: DataOperation;
  readonly columns: readonly string[];
};

/** Where a network destination sits relative to the perimeter; declared, not inferred. */
export type NetworkZone = "loopback" | "internal" | "external";

/**
 * A destination a tool's upstream lives at. `host` is a lowercase name, an IPv4/IPv6 literal or
 * `*.suffix`; `protocol` is an open scheme-like token (`https`, `grpc`, `postgres`, ...), so a new
 * protocol needs no model change. Egress only in v1.
 */
export type EndpointDecl = {
  readonly id: string;
  readonly host: string;
  readonly port: number;
  readonly protocol: string;
  readonly zone: NetworkZone;
};

export type ToolDecl = {
  readonly kind: "tool";
  readonly id: string;
  readonly arguments: readonly ArgumentDecl[];
  readonly effects: readonly DataEffect[];
  readonly endpoints: readonly EndpointDecl[];
};

/** A column's static data class; rows carry their own class in `dataClassColumn`. */
export type ColumnDecl = { readonly name: string; readonly dataClass?: DataClassId };

/** Governed data. `target.dataClass` / `target.branch` of a row live in these columns. */
export type DatasetDecl = {
  readonly kind: "dataset";
  readonly id: string;
  readonly columns: readonly ColumnDecl[];
  readonly dataClassColumn: string;
  readonly branchColumn?: string;
};

export type ResourceDecl = ToolDecl | DatasetDecl;

export type DataClassDecl = { readonly id: DataClassId };

export type BranchDecl = { readonly id: string };

// --- Rules ----------------------------------------------------------------------------------

export type IRAction = "invoke" | "read" | "write";

/** Which resources a rule ranges over. */
export type TargetSelector =
  | { readonly kind: "tool"; readonly tool: string }
  | { readonly kind: "any_tool" }
  | { readonly kind: "data"; readonly dataClass?: DataClassId };

export type ArgumentTest =
  | { readonly op: "eq"; readonly value: string | number | boolean }
  | { readonly op: "in"; readonly values: readonly string[] | readonly number[] }
  | { readonly op: "gte" | "lte"; readonly value: number };

/**
 * One statement about one semantic fact:
 * - `actor.*`: the human the agent acts for (present, roles, home branch);
 * - `target.branch` / `target.dataClass`: the branch and data class of the data touched;
 * - `request.hour`: hour of the request, 0..23, supplied by the trusted caller;
 * - `argument.<name>`: a tool-call argument.
 * Each layer binds facts to its own sources (see the lowerings).
 */
export type Atom =
  | { readonly kind: "acting_for_user" }
  | { readonly kind: "actor_has_roles"; readonly roles: readonly string[] }
  | { readonly kind: "target_branch_is_actor_branch" }
  | { readonly kind: "target_branch_in"; readonly branches: readonly string[] }
  /** Half-open window [from, to). */
  | { readonly kind: "request_hour_in"; readonly from: number; readonly to: number }
  | { readonly kind: "target_data_class_in"; readonly classes: readonly DataClassId[] }
  /** All tests hold; `whenAbsent` is the atom's value when the argument is missing. */
  | {
      readonly kind: "argument";
      readonly name: string;
      readonly tests: readonly ArgumentTest[];
      readonly whenAbsent: "fails" | "holds";
    };

export type Condition =
  | { readonly kind: "all_of"; readonly of: readonly Condition[] }
  | { readonly kind: "any_of"; readonly of: readonly Condition[] }
  | { readonly kind: "not"; readonly of: Condition }
  | Atom;

/** Duties beyond allow/deny. No v1 layer can enforce one, so lowerings fail closed on them. */
export type Obligation = { readonly kind: "co_sign"; readonly role: string };

export type IRRule = {
  /** Content address: "ir-" + 32 hex of SHA-256 over the canonical rule without its id. */
  readonly id: string;
  readonly effect: "allow" | "deny";
  /** The agent must carry all of these labels; [] = every agent. */
  readonly subject: { readonly agentLabels: readonly string[] };
  readonly actions: readonly IRAction[];
  readonly target: TargetSelector;
  /** Canonical form: a root `all` (flattened, sorted, de-duplicated). */
  readonly condition: Condition;
  readonly obligations: readonly Obligation[];
};

export type SecurityPolicyIR = {
  readonly version: "ir-v1";
  readonly subjects: readonly SubjectDecl[];
  readonly resources: readonly ResourceDecl[];
  readonly dataClasses: readonly DataClassDecl[];
  readonly branches: readonly BranchDecl[];
  readonly rules: readonly IRRule[];
};

// --- Lift -----------------------------------------------------------------------------------

export type LiftErrorCode =
  | "invalid_proposal"
  | "not_policies"
  | "invalid_vocabulary"
  | "unknown_reference"
  | "inconsistent_intent"
  | "lift_error";

/** `path`: schema field names and indices only, never values. */
export type LiftResult =
  | { readonly ok: true; readonly ir: SecurityPolicyIR }
  | { readonly ok: false; readonly code: LiftErrorCode; readonly path?: string };

// --- Layers ---------------------------------------------------------------------------------

export type LayerName = "cedar" | "database" | "network" | "dataflow";

export type LoweringErrorCode =
  | "invalid_ir"
  | "unsupported_construct"
  | "unsupported_obligation"
  | "unsupported_identifier"
  | "schema_error"
  | "lowering_error";

/** Which artifacts of the layer each IR rule produced: the formal link back to the IR. */
export type LoweringTrace = readonly {
  readonly ruleId: string;
  readonly artifacts: readonly string[];
}[];

export type LoweringResult<TOutput> =
  | { readonly ok: true; readonly output: TOutput; readonly trace: LoweringTrace }
  | { readonly ok: false; readonly code: LoweringErrorCode };

export type Lowering<TOutput> = {
  readonly layer: LayerName;
  /** Never throws. The input is validated as untrusted IR. */
  lower(ir: unknown): LoweringResult<TOutput>;
};

/** Policies + schema, as policy-engine validates and evaluates them. */
export type CedarBundle = ValidationBundle;

// --- Database policy spec (a specification, not SQL) ----------------------------------------

export type SessionFact = "actor.id" | "actor.branch" | "actor.roles" | "request.hour";

export type DbPrivilege =
  "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "TRUNCATE" | "REFERENCES" | "TRIGGER" | "MAINTAIN";

export type DbCommand = "SELECT" | "INSERT" | "UPDATE" | "DELETE";

/** Row predicate over the row's columns and the session facts the PEP sets per transaction. */
export type DbPredicate =
  | { readonly op: "and" | "or"; readonly args: readonly DbPredicate[] }
  | { readonly op: "not"; readonly arg: DbPredicate }
  | { readonly op: "true" }
  | { readonly op: "false" }
  | { readonly op: "column_in"; readonly column: string; readonly values: readonly string[] }
  | { readonly op: "column_eq_fact"; readonly column: string; readonly fact: SessionFact }
  | { readonly op: "fact_present"; readonly fact: SessionFact }
  | {
      readonly op: "fact_contains_all";
      readonly fact: SessionFact;
      readonly values: readonly string[];
    }
  | {
      readonly op: "fact_int_range";
      readonly fact: SessionFact;
      readonly from: number;
      readonly to: number;
    };

export type DbRole = {
  /** "agents:<label>+<label>" for a label set, "agents:*" for every agent. */
  readonly id: string;
  readonly agentLabels: readonly string[];
  readonly login: boolean;
  readonly superuser: boolean;
  readonly bypassRowLevelSecurity: boolean;
  readonly createRole: boolean;
  readonly createDatabase: boolean;
  readonly replication: boolean;
  readonly memberOf: readonly string[];
};

export type DbTable = {
  readonly name: string;
  readonly dataClassColumn: string;
  readonly branchColumn?: string;
  readonly rowLevelSecurity: { readonly enabled: boolean; readonly forced: boolean };
  readonly owner?: string;
};

/** "PUBLIC" or a role id. */
export type DbGrantee = string;

export type DbGrant = {
  readonly grantee: DbGrantee;
  readonly table: string;
  readonly privilege: DbPrivilege;
  /** Column list; absent = the whole table (including columns added later). */
  readonly columns?: readonly string[];
  readonly withGrantOption: boolean;
  /** IR rule ids. */
  readonly sources: readonly string[];
};

export type DbRowPolicy = {
  readonly table: string;
  readonly command: DbCommand;
  readonly mode: "permissive" | "restrictive";
  readonly appliesTo: DbGrantee;
  readonly using?: DbPredicate;
  readonly withCheck?: DbPredicate;
  readonly sources: readonly string[];
};

export type DbRevoke = {
  readonly from: DbGrantee;
  readonly table: string;
  readonly privileges: "ALL" | readonly DbPrivilege[];
  readonly columns?: readonly string[];
  readonly sources: readonly string[];
};

export type DatabasePolicySpec = {
  readonly version: "db-v1";
  /** Settings the PEP must SET LOCAL in every transaction, from the trusted resolver. */
  readonly sessionFacts: readonly {
    readonly fact: SessionFact;
    readonly setting: string;
    readonly type: "text" | "text[]" | "int";
  }[];
  readonly roles: readonly DbRole[];
  readonly tables: readonly DbTable[];
  readonly grants: readonly DbGrant[];
  readonly rowPolicies: readonly DbRowPolicy[];
  readonly revokes: readonly DbRevoke[];
};

// --- Network policy spec (egress allow-list, a specification for egress-guard) ----------------

/**
 * Egress-guard semantics: a connection `tool → endpoint` is admissible for a request iff some
 * permit's `rule` applies to the request and no restriction's `rule` applies. Conditions are not
 * restated: they are the IR rules themselves, so the layer cannot widen them.
 */
export type NetworkPermit = {
  readonly tool: string;
  readonly endpoint: string;
  readonly host: string;
  readonly port: number;
  readonly protocol: string;
  readonly zone: NetworkZone;
  /** The IR allow rule whose applicability permits this egress. */
  readonly rule: string;
  readonly sources: readonly string[];
};

export type NetworkRestriction = {
  readonly tool: string;
  /** The IR deny rule whose applicability forbids every egress of the tool. */
  readonly rule: string;
  readonly sources: readonly string[];
};

export type NetworkWithheld = {
  readonly tool: string;
  readonly endpoint: string;
  readonly reason: "tool_not_invocable" | "handles_restricted_class";
};

export type NetworkPolicySpec = {
  readonly version: "net-v1";
  readonly defaultAction: "deny";
  readonly permits: readonly NetworkPermit[];
  readonly restrictions: readonly NetworkRestriction[];
  /** Declared destinations the policy refuses to open (informational). */
  readonly withheld: readonly NetworkWithheld[];
};

// --- Data-flow policy spec (taint labels and admissible flows) -------------------------------

/**
 * Where governed data can go once a tool touched it: the tool result to the agent, the agent
 * into another tool's arguments, the tool's own upstream by zone, and the audit log (digests
 * only).
 */
export type FlowSink =
  "agent_response" | "other_tool" | "internal_network" | "external_network" | "audit_log";

/** How a data class reaches the agent: through a tool call or a direct data read. */
export type FlowChannel =
  { readonly kind: "tool"; readonly tool: string } | { readonly kind: "data" };

export type DataFlow = {
  readonly label: DataClassId;
  readonly sink: FlowSink;
  /** For `other_tool`: the receiving tool; for the network sinks: the tool owning the endpoint. */
  readonly via: FlowChannel;
  readonly sources: readonly string[];
};

export type DataFlowPolicySpec = {
  readonly version: "flow-v1";
  readonly defaultAction: "deny";
  /** Taint labels: every data class of the IR. */
  readonly labels: readonly DataClassId[];
  readonly sinks: readonly { readonly sink: FlowSink; readonly contents: "data" | "digest" }[];
  /** Admissible flows; every other (label, sink) pair is denied. */
  readonly flows: readonly DataFlow[];
};

// --- Cross-layer consistency ----------------------------------------------------------------

export type ConsistencyCode =
  /** An IR allow is not realized in a layer (availability). */
  | "coverage_gap"
  | "forbid_not_enforced_at_cedar"
  | "forbid_not_enforced_at_db"
  | "excessive_cedar_permit"
  | "excessive_db_privilege"
  /** Cedar/DB keep a class in, but the network or data-flow layer would let it leave. */
  | "secrecy_can_egress"
  /** A network destination the IR does not call for. */
  | "network_egress_too_broad"
  /** A data flow into a sink the IR nowhere sanctions. */
  | "dataflow_sink_not_restricted"
  /** A layer names a subject, resource, data class or branch the IR does not declare. */
  | "unknown_reference"
  /** A deviation that grants nothing (an extra restriction, another schema). */
  | "layer_drift"
  /** The check itself could not run; nothing is certified. */
  | "check_error";

export type ConsistencyFinding = {
  readonly code: ConsistencyCode;
  readonly layer: LayerName | "ir";
  /** IR rules the finding concerns (may be empty). */
  readonly ruleIds: readonly string[];
  /** Location in the checked input: field names and indices only. */
  readonly path: string;
  /** Fixed sub-code, e.g. "bypass_rls", "grant_missing". */
  readonly detail: string;
};

/**
 * How completely a layer enforces a rule on its own: `full`; `partial` (facts the layer cannot
 * see were projected away); `none` (a deny the layer cannot enforce soundly); `not_applicable`
 * (the rule has no projection onto the layer).
 */
export type LayerEnforcement = "full" | "partial" | "none" | "not_applicable";

export type DatabaseEnforcement = LayerEnforcement;

export type RuleEnforcement = {
  readonly ruleId: string;
  readonly cedar: "full";
  readonly database: LayerEnforcement;
  readonly network: LayerEnforcement;
  readonly dataFlow: LayerEnforcement;
};

export type ConsistencyReport = {
  /** Every layer is exactly the IR's projection onto it: no findings. */
  readonly consistent: boolean;
  /** `consistent`, and every layer enforces every rule in full (or has no projection of it). */
  readonly fullyEnforced: boolean;
  readonly findings: readonly ConsistencyFinding[];
  readonly enforcement: readonly RuleEnforcement[];
};
