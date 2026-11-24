import {
  authorizationAnswerSchema,
  type CedarPort,
  checkParseAnswerSchema,
  describeCedarError,
  loadCedar,
  toAuthorizationCall,
  toValidationCall,
  validationAnswerSchema,
} from "./cedar-adapter";
import {
  authorizationBundleSchema,
  authzRequestSchema,
  issuesToDiagnostics,
  validationBundleSchema,
} from "./input";
import type {
  AuthorizationBundle,
  AuthzDecision,
  AuthzRequest,
  Diagnostic,
  EngineInfo,
  EntityRef,
  EntityStore,
  PolicyEngine,
  ValidationBundle,
  ValidationResult,
} from "./types";

/**
 * Fixed messages for diagnostics about request data. Cedar's own messages for these cases
 * echo context and attribute values verbatim, so they are never passed through.
 */
const MESSAGES = {
  duplicateEntity: "entity store contains a duplicate entity uid",
  requestError: "request, context or entities do not conform to the schema",
  evaluationError: "policy evaluation failed; the decision fails closed to deny",
  engineError: "authorization engine failure; the decision fails closed to deny",
  unexpectedAnswer: "authorization engine returned an unexpected answer",
} as const;

function compareText(left: string | undefined, right: string | undefined): number {
  const a = left ?? "";
  const b = right ?? "";
  if (a === b) {
    return 0;
  }
  return a < b ? -1 : 1;
}

/** Total, locale-independent order: identical inputs always yield identical outputs. */
function sortDiagnostics(diagnostics: readonly Diagnostic[]): Diagnostic[] {
  return diagnostics.toSorted(
    (left, right) =>
      compareText(left.code, right.code) ||
      compareText(left.policyId, right.policyId) ||
      compareText(left.path, right.path) ||
      compareText(left.message, right.message),
  );
}

function diagnostic(
  code: Diagnostic["code"],
  message: string,
  location: { readonly policyId?: string; readonly path?: string } = {},
): Diagnostic {
  return { code, severity: "error", message, ...location };
}

function deny(errors: readonly Diagnostic[]): AuthzDecision {
  return { decision: "deny", reasons: [], errors: sortDiagnostics(errors) };
}

function invalid(errors: readonly Diagnostic[]): ValidationResult {
  return { valid: false, errors: sortDiagnostics(errors), warnings: [] };
}

function uidKey(ref: EntityRef): string {
  return `${ref.type}\u0000${ref.id}`;
}

/** Cedar accepts duplicate and missing entities (missing principal can still match a permit). */
function checkEntityStore(request: AuthzRequest, entities: EntityStore): Diagnostic[] {
  const known = new Set<string>();
  const duplicates: Diagnostic[] = [];
  entities.forEach((entity, index) => {
    const key = uidKey(entity.uid);
    if (known.has(key)) {
      duplicates.push(
        diagnostic("duplicate_entity", MESSAGES.duplicateEntity, {
          path: `entities.${String(index)}`,
        }),
      );
    }
    known.add(key);
  });
  if (duplicates.length > 0) {
    return duplicates;
  }

  const required: [string, EntityRef][] = [
    ["principal", request.principal],
    ["resource", request.resource],
  ];
  if (request.context.onBehalfOf !== undefined) {
    required.push(["context.onBehalfOf", request.context.onBehalfOf]);
  }
  return required
    .filter(([, ref]) => !known.has(uidKey(ref)))
    .map(([path]) =>
      diagnostic("unknown_entity", `${path} entity is not present in the entity store`, { path }),
    );
}

/** Steps shared by validate() and authorize(): schema parse, per-policy parse, strict validation. */
function validateBundle(cedar: CedarPort, bundle: ValidationBundle): ValidationResult {
  const schemaAnswer = checkParseAnswerSchema.safeParse(cedar.checkParseSchema(bundle.schema));
  if (!schemaAnswer.success) {
    return invalid([diagnostic("engine_error", MESSAGES.unexpectedAnswer)]);
  }
  if (schemaAnswer.data.type === "failure") {
    return invalid(
      schemaAnswer.data.errors.map((e) => diagnostic("schema_error", describeCedarError(e))),
    );
  }

  // Parse policies one by one so every parse error is attributed to its policy id.
  const parseErrors: Diagnostic[] = [];
  for (const [policyId, source] of Object.entries(bundle.policies).toSorted(([a], [b]) =>
    compareText(a, b),
  )) {
    const answer = checkParseAnswerSchema.safeParse(
      cedar.checkParsePolicySet({ staticPolicies: { [policyId]: source } }),
    );
    if (!answer.success) {
      return invalid([diagnostic("engine_error", MESSAGES.unexpectedAnswer, { policyId })]);
    }
    if (answer.data.type === "failure") {
      parseErrors.push(
        ...answer.data.errors.map((e) =>
          diagnostic("policy_parse_error", describeCedarError(e), { policyId }),
        ),
      );
    }
  }
  if (parseErrors.length > 0) {
    return invalid(parseErrors);
  }

  const answer = validationAnswerSchema.safeParse(cedar.validate(toValidationCall(bundle)));
  if (!answer.success) {
    return invalid([diagnostic("engine_error", MESSAGES.unexpectedAnswer)]);
  }
  if (answer.data.type === "failure") {
    return invalid(
      answer.data.errors.map((e) => diagnostic("policy_parse_error", describeCedarError(e))),
    );
  }

  const errors = answer.data.validationErrors.map((e) =>
    diagnostic("policy_validation_error", describeCedarError(e.error), { policyId: e.policyId }),
  );
  const warnings: Diagnostic[] = [
    ...answer.data.validationWarnings.map((w): Diagnostic => ({
      code: "policy_warning",
      severity: "warning",
      message: describeCedarError(w.error),
      policyId: w.policyId,
    })),
    ...answer.data.otherWarnings.map((w): Diagnostic => ({
      code: "policy_warning",
      severity: "warning",
      message: describeCedarError(w),
    })),
  ];
  return {
    valid: errors.length === 0,
    errors: sortDiagnostics(errors),
    warnings: sortDiagnostics(warnings),
  };
}

function validate(cedar: CedarPort, rawBundle: unknown): ValidationResult {
  const bundle = validationBundleSchema.safeParse(rawBundle);
  if (!bundle.success) {
    return invalid(issuesToDiagnostics("invalid_bundle", bundle.error));
  }
  return validateBundle(cedar, bundle.data);
}

function authorize(cedar: CedarPort, rawRequest: unknown, rawBundle: unknown): AuthzDecision {
  const request = authzRequestSchema.safeParse(rawRequest);
  if (!request.success) {
    return deny(issuesToDiagnostics("invalid_request", request.error));
  }
  const bundle = authorizationBundleSchema.safeParse(rawBundle);
  if (!bundle.success) {
    return deny(issuesToDiagnostics("invalid_bundle", bundle.error));
  }

  const storeErrors = checkEntityStore(request.data, bundle.data.entities);
  if (storeErrors.length > 0) {
    return deny(storeErrors);
  }

  // A bundle that is not statically valid against the schema never takes part in a decision.
  const validation = validateBundle(cedar, bundle.data);
  if (!validation.valid) {
    return deny(validation.errors);
  }

  const answer = authorizationAnswerSchema.safeParse(
    cedar.isAuthorized(toAuthorizationCall(request.data, bundle.data)),
  );
  if (!answer.success) {
    return deny([diagnostic("engine_error", MESSAGES.unexpectedAnswer)]);
  }
  if (answer.data.type === "failure") {
    return deny([diagnostic("request_error", MESSAGES.requestError)]);
  }

  const { decision, diagnostics } = answer.data.response;
  // Cedar skips a policy whose evaluation errors, so an erroring forbid would let a permit
  // through. The PDP is stricter: any evaluation error denies.
  if (diagnostics.errors.length > 0) {
    return deny(
      diagnostics.errors.map((e) =>
        diagnostic("evaluation_error", MESSAGES.evaluationError, { policyId: e.policyId }),
      ),
    );
  }

  const reasons = [...new Set(diagnostics.reason)].sort();
  return decision === "allow"
    ? { decision: "allow", reasons, errors: [] }
    : { decision: "deny", reasons, errors: [] };
}

/** Builds an engine over a Cedar port. Internal: tests inject faulty ports through it. */
export function createEngine(cedar: CedarPort): PolicyEngine {
  const info: EngineInfo = Object.freeze({
    backend: "cedar",
    backendVersion: cedar.getCedarVersion(),
    languageVersion: cedar.getCedarLangVersion(),
  });

  return Object.freeze({
    info,
    authorize: (request: AuthzRequest, bundle: AuthorizationBundle): AuthzDecision => {
      try {
        return authorize(cedar, request, bundle);
      } catch {
        return deny([diagnostic("engine_error", MESSAGES.engineError)]);
      }
    },
    validate: (bundle: ValidationBundle): ValidationResult => {
      try {
        return validate(cedar, bundle);
      } catch {
        return invalid([diagnostic("engine_error", MESSAGES.engineError)]);
      }
    },
  });
}

/**
 * Creates the Policy Decision Point. The Cedar WASM module is loaded once per process and
 * shared by all engines. Rejects only if the engine cannot be loaded at all.
 */
export async function createPolicyEngine(): Promise<PolicyEngine> {
  return createEngine(await loadCedar());
}
