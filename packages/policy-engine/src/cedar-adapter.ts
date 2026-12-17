import type * as Cedar from "@cedar-policy/cedar-wasm/nodejs";
import type {
  AuthorizationCall,
  CedarValueJson,
  Context,
  EntityJson,
  ValidationCall,
} from "@cedar-policy/cedar-wasm/nodejs";
import { z } from "zod";

import type {
  ArgumentValue,
  AuthorizationBundle,
  AuthzRequest,
  Entity,
  EntityRef,
  ValidationBundle,
} from "./types";

/** The subset of the Cedar WASM API the engine relies on (all functions are synchronous). */
export type CedarPort = Pick<
  typeof Cedar,
  | "checkParsePolicySet"
  | "checkParseSchema"
  | "getCedarLangVersion"
  | "getCedarVersion"
  | "isAuthorized"
  | "validate"
>;

let cedarModule: Promise<CedarPort> | undefined;

/**
 * Loads the Cedar WASM module once per process. The `nodejs` build reads and compiles the
 * bundled .wasm from local disk: no network. A failed load is not cached, so a later call
 * can retry; until then no engine exists and the caller must deny.
 */
export function loadCedar(): Promise<CedarPort> {
  cedarModule ??= import("@cedar-policy/cedar-wasm/nodejs").catch((error: unknown) => {
    cedarModule = undefined;
    throw error;
  });
  return cedarModule;
}

// --- Cedar answers are an input boundary too: unexpected shapes fail closed. ---------

const detailedError = z.object({
  message: z.string(),
  help: z.string().nullable().optional(),
});

const policyError = z.object({ policyId: z.string(), error: detailedError });

export const checkParseAnswerSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("success") }),
  z.object({ type: z.literal("failure"), errors: z.array(detailedError) }),
]);

export const validationAnswerSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("success"),
    validationErrors: z.array(policyError),
    validationWarnings: z.array(policyError),
    otherWarnings: z.array(detailedError),
  }),
  z.object({ type: z.literal("failure"), errors: z.array(detailedError) }),
]);

export const authorizationAnswerSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("success"),
    response: z.object({
      decision: z.enum(["allow", "deny"]),
      diagnostics: z.object({
        reason: z.array(z.string()),
        errors: z.array(policyError),
      }),
    }),
  }),
  z.object({ type: z.literal("failure"), errors: z.array(detailedError) }),
]);

export type CedarDetailedError = z.output<typeof detailedError>;

/** Engine message for author-supplied artifacts (schema, policies). */
export function describeCedarError(error: CedarDetailedError): string {
  return typeof error.help === "string" && error.help.length > 0
    ? `${error.message} (help: ${error.help})`
    : error.message;
}

// --- Mapping of the neutral contract to Cedar JSON ------------------------------------

function toUid(ref: EntityRef): { type: string; id: string } {
  return { type: ref.type, id: ref.id };
}

function toCedarArgument(value: ArgumentValue): CedarValueJson {
  return typeof value === "object" ? [...value] : value;
}

/** Code-unit order of keys: deterministic and locale-independent. */
function byKey(left: readonly [string, unknown], right: readonly [string, unknown]): number {
  if (left[0] === right[0]) {
    return 0;
  }
  return left[0] < right[0] ? -1 : 1;
}

function toCedarAttrs(attrs: Entity["attrs"]): Record<string, CedarValueJson> {
  if ("labels" in attrs) {
    return { labels: [...attrs.labels] };
  }
  if ("roles" in attrs) {
    return { roles: [...attrs.roles], branch: attrs.branch };
  }
  if ("server" in attrs) {
    return { server: attrs.server, sensitivity: attrs.sensitivity };
  }
  if ("kzBvuOutcome" in attrs) {
    return {
      bin: attrs.bin,
      country: attrs.country,
      kzBvuOutcome: attrs.kzBvuOutcome,
      ofacOutcome: attrs.ofacOutcome,
      emailDomainOutcome: attrs.emailDomainOutcome,
    };
  }
  if ("deploymentId" in attrs) {
    return { deploymentId: attrs.deploymentId };
  }
  return { dataClass: attrs.dataClass, branch: attrs.branch };
}

function toCedarEntity(entity: Entity): EntityJson {
  return { uid: toUid(entity.uid), attrs: toCedarAttrs(entity.attrs), parents: [] };
}

function toCedarContext(request: AuthzRequest): Context {
  if (request.action === "approveAdmission") {
    return { snapshotDate: request.context.snapshotDate };
  }
  const { onBehalfOf, branch, hour, dataClass } = request.context;
  const args: Record<string, CedarValueJson> = {};
  for (const [name, value] of Object.entries(request.context.arguments).sort(byKey)) {
    args[name] = toCedarArgument(value);
  }
  const base: Context = { branch, hour, dataClass, arguments: args };
  return onBehalfOf === undefined
    ? base
    : { ...base, onBehalfOf: { __entity: { type: onBehalfOf.type, id: onBehalfOf.id } } };
}

function toStaticPolicies(bundle: ValidationBundle): Record<string, string> {
  const policies: Record<string, string> = {};
  for (const [id, source] of Object.entries(bundle.policies).sort(byKey)) {
    policies[id] = source;
  }
  return policies;
}

export function toValidationCall(bundle: ValidationBundle): ValidationCall {
  return {
    schema: bundle.schema,
    policies: { staticPolicies: toStaticPolicies(bundle) },
    validationSettings: { mode: "strict" },
  };
}

export function toAuthorizationCall(
  request: AuthzRequest,
  bundle: AuthorizationBundle,
): AuthorizationCall {
  return {
    principal: toUid(request.principal),
    action: { type: "Action", id: request.action },
    resource: toUid(request.resource),
    context: toCedarContext(request),
    schema: bundle.schema,
    validateRequest: true,
    policies: { staticPolicies: toStaticPolicies(bundle) },
    entities: bundle.entities.map(toCedarEntity),
  };
}
