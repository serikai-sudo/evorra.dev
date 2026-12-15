import { randomUUID } from "node:crypto";

import { AuditError } from "./errors";
import { createAuditAppender } from "./postgres-sink";
import {
  ACCOUNT_EVENT_KINDS,
  OPERATOR_OUTCOMES,
  OPERATOR_ROLES,
  POLICY_EVENT_KINDS,
  TENANT_EVENT_KINDS,
  type AccountEventKind,
  type AuditSinkConfig,
  type OperatorEvent,
  type OperatorOutcome,
  type OperatorRoleName,
  type PolicyEventKind,
  type TenantEventKind,
} from "./types";

/**
 * Writing what an operator did (domain 20, step 20a). Until this existed, a policy change left no
 * trace at all: the control plane recompiled and re-ran the attack suite, and then nothing was
 * recorded anywhere, so there was no way to say afterwards who proposed a rule, who approved it
 * or when it went live.
 *
 * These records go into `audit_events`, the same table and the same SHA-256 hash chain as an
 * agent's calls, through the same transaction and the same `audit_chain_lock`. That is the point:
 * one `verifyAuditChain` and one set of signed checkpoints then cover an operator's decisions and
 * an agent's calls together, in the order they actually happened. The event type is a separate
 * TypeScript type (`OperatorEvent`) because `AuditEvent` mirrors the port of
 * @mcpshield/server-factory byte for byte and the factory must not declare events it never emits.
 *
 * The same writer carries account actions (operator onboarding): who was invited, who activated
 * their own account, whose role changed and who was deactivated. They belong in this chain for
 * the same reason policy actions do — the set of people who may sign in decides who can change a
 * policy at all, so a change to it that left no trace would undo the guarantee above.
 *
 * What never reaches a record: the password, the TOTP seed, the submitted code, the signature,
 * the invitation link. `outcome` is a closed set of codes, so a record says that a login failed
 * and not why in detail.
 */

export type OperatorAuditWriter = {
  /** Appends one operator action. Rejects with `AuditError`; never retries. */
  record(event: OperatorEvent): Promise<void>;
};

type ActionBase = {
  readonly operatorSub: string;
  readonly outcome: OperatorOutcome;
  /** Injected so a caller's records are reproducible; defaults to the wall clock. */
  readonly now?: () => number;
};

/**
 * The shapes of the event itself: a login names nothing further, a policy action always names a
 * version, an account action always names the account it concerns, and a tenant action always
 * names the application and the workspace it became. An approval of nothing, a
 * login that claims a version, or a role change that names one side only is an incoherent record,
 * and a reader of the trail cannot tell an incoherent record from a true one.
 */
export type OperatorActionInput =
  | ({ readonly kind: "operator_login" } & ActionBase)
  | ({
      readonly kind: PolicyEventKind;
      readonly versionNumber: number;
      readonly irHash: string;
    } & ActionBase)
  | ({
      readonly kind: "operator_invited" | "operator_activated";
      readonly subjectSub: string;
      readonly roles: readonly OperatorRoleName[];
    } & ActionBase)
  | ({
      readonly kind: "role_changed";
      readonly subjectSub: string;
      readonly fromRoles: readonly OperatorRoleName[];
      readonly toRoles: readonly OperatorRoleName[];
    } & ActionBase)
  | ({
      readonly kind: "operator_deactivated";
      readonly subjectSub: string;
    } & ActionBase)
  | ({
      readonly kind: TenantEventKind;
      readonly applicationId: string;
      readonly workspaceId: string;
    } & ActionBase);

const MAX_INSTANT = 8_640_000_000_000_000;

function isPolicyKind(value: unknown): value is PolicyEventKind {
  return typeof value === "string" && POLICY_EVENT_KINDS.includes(value as PolicyEventKind);
}

function isAccountKind(value: unknown): value is AccountEventKind {
  return typeof value === "string" && ACCOUNT_EVENT_KINDS.includes(value as AccountEventKind);
}

function isTenantKind(value: unknown): value is TenantEventKind {
  return typeof value === "string" && TENANT_EVENT_KINDS.includes(value as TenantEventKind);
}

function isOutcome(value: unknown): value is OperatorOutcome {
  return typeof value === "string" && OPERATOR_OUTCOMES.includes(value as OperatorOutcome);
}

/** One to three known roles, no duplicates: the bound `operator_accounts` itself holds. */
function isRoleList(value: unknown): value is readonly OperatorRoleName[] {
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= 3 &&
    value.every(
      (role: unknown) =>
        typeof role === "string" && OPERATOR_ROLES.includes(role as OperatorRoleName),
    ) &&
    new Set(value).size === value.length
  );
}

/** `op-` plus a uuid: an operator action is not a tool call and has no call id. */
export function operatorRequestId(): string {
  return `op-${randomUUID()}`;
}

/**
 * Builds the event. Separate from the write so a caller can hash, inspect or test a record
 * without a database, exactly as `prepareEvent` allows for an agent event. Throws
 * `AuditError("invalid_event")` on anything the chain would not accept.
 */
export function buildOperatorEvent(input: unknown): OperatorEvent {
  if (typeof input !== "object" || input === null) {
    throw new AuditError("invalid_event");
  }
  const kind: unknown = Reflect.get(input, "kind");
  const operatorSub: unknown = Reflect.get(input, "operatorSub");
  const outcome: unknown = Reflect.get(input, "outcome");
  const versionNumber: unknown = Reflect.get(input, "versionNumber");
  const irHash: unknown = Reflect.get(input, "irHash");
  const subjectSub: unknown = Reflect.get(input, "subjectSub");
  const roles: unknown = Reflect.get(input, "roles");
  const fromRoles: unknown = Reflect.get(input, "fromRoles");
  const toRoles: unknown = Reflect.get(input, "toRoles");
  const applicationId: unknown = Reflect.get(input, "applicationId");
  const workspaceId: unknown = Reflect.get(input, "workspaceId");
  const now: unknown = Reflect.get(input, "now");
  const isLogin = kind === "operator_login";
  const isPolicy = isPolicyKind(kind);
  const isAccount = isAccountKind(kind);
  const isTenant = isTenantKind(kind);
  if (
    (!isLogin && !isPolicy && !isAccount && !isTenant) ||
    !isOutcome(outcome) ||
    typeof operatorSub !== "string" ||
    operatorSub.length === 0 ||
    (now !== undefined && typeof now !== "function")
  ) {
    throw new AuditError("invalid_event");
  }
  // Coherence, decided here rather than left to the schema: every kind names exactly the fields
  // its shape declares. A field belonging to another kind is refused rather than dropped,
  // because a caller that passed one believes it was recorded.
  //
  // Only presence is judged. Whether the actor is the subject, or whether a role change changed
  // anything, is not this layer's business: four-eyes is enforced where the action happens, and
  // a chain that declined to record a suspicious action would be worse than one that records it.
  const namesVersion = versionNumber !== undefined || irHash !== undefined;
  const namesSubject = subjectSub !== undefined;
  const namesRoles = roles !== undefined;
  const namesChange = fromRoles !== undefined || toRoles !== undefined;
  const namesTenant = applicationId !== undefined || workspaceId !== undefined;
  if (isLogin && (namesVersion || namesSubject || namesRoles || namesChange || namesTenant)) {
    throw new AuditError("invalid_event");
  }
  if (isPolicy) {
    if (namesSubject || namesRoles || namesChange || namesTenant) {
      throw new AuditError("invalid_event");
    }
    // A policy action names exactly one version, with the IR address of the policy it concerns.
    if (typeof versionNumber !== "number" || typeof irHash !== "string") {
      throw new AuditError("invalid_event");
    }
  }
  if (isAccount) {
    const wantsRoles = kind === "operator_invited" || kind === "operator_activated";
    const wantsChange = kind === "role_changed";
    if (
      namesVersion ||
      namesTenant ||
      typeof subjectSub !== "string" ||
      subjectSub.length === 0 ||
      namesRoles !== wantsRoles ||
      namesChange !== wantsChange ||
      (wantsRoles && !isRoleList(roles)) ||
      (wantsChange && (!isRoleList(fromRoles) || !isRoleList(toRoles)))
    ) {
      throw new AuditError("invalid_event");
    }
  }
  if (isTenant) {
    // The application and the workspace it became, and nothing about a person or a policy: the
    // subject is a company, which has no account yet.
    if (
      namesVersion ||
      namesSubject ||
      namesRoles ||
      namesChange ||
      typeof applicationId !== "string" ||
      typeof workspaceId !== "string"
    ) {
      throw new AuditError("invalid_event");
    }
  }
  let instant: unknown;
  try {
    instant = now === undefined ? Date.now() : (now as () => unknown)();
  } catch {
    throw new AuditError("invalid_event");
  }
  if (
    typeof instant !== "number" ||
    !Number.isSafeInteger(instant) ||
    instant < 0 ||
    instant > MAX_INSTANT
  ) {
    throw new AuditError("invalid_event");
  }
  const base = {
    requestId: operatorRequestId(),
    operatorSub,
    outcome,
    // Milliseconds only: the payload carries this instant in ISO 8601 and a finer column value
    // could hide an edit, exactly as for an agent event.
    timestamp: new Date(instant - (instant % 1)),
  };
  if (isLogin) {
    return { kind: "operator_login", ...base };
  }
  if (isPolicy) {
    // The shapes above guarantee these two; the schema in `event.ts` decides their form.
    return {
      kind,
      ...base,
      versionNumber: versionNumber as number,
      irHash: irHash as string,
    };
  }
  if (isTenant) {
    // The shapes above guarantee both strings; the schema in `event.ts` decides their form.
    return {
      kind,
      ...base,
      applicationId: applicationId as string,
      workspaceId: workspaceId as string,
    };
  }
  const subject = subjectSub as string;
  if (kind === "role_changed") {
    return {
      kind,
      ...base,
      subjectSub: subject,
      fromRoles: fromRoles as readonly OperatorRoleName[],
      toRoles: toRoles as readonly OperatorRoleName[],
    };
  }
  if (kind === "operator_deactivated") {
    return { kind, ...base, subjectSub: subject };
  }
  return { kind, ...base, subjectSub: subject, roles: roles as readonly OperatorRoleName[] };
}

/**
 * A writer over the same appender the agent sink uses, so there is one chain and one ordering.
 * Throws `AuditError("invalid_argument")` at construction for an unusable database.
 */
export function createOperatorAuditWriter(config: AuditSinkConfig): OperatorAuditWriter {
  const append = createAuditAppender(config, "operator");
  return {
    record: (event: OperatorEvent): Promise<void> => append(event),
  };
}

/**
 * Builds the event and appends it in one call: what a control-plane action does. The event is
 * returned so the caller can report the request id it recorded under.
 */
export async function recordOperatorAction(
  writer: OperatorAuditWriter,
  input: OperatorActionInput,
): Promise<OperatorEvent> {
  const event = buildOperatorEvent(input);
  await writer.record(event);
  return event;
}
