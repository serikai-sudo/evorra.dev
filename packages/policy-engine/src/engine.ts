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
  exceedsPolicyLimits,
  issuesToDiagnostics,
  LIMITS,
  measureSource,
  snapshotPlainData,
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
  poisoned:
    "authorization engine is unavailable: the backend trapped earlier in this process; restart required",
  notPlainData: "input must be plain data (own enumerable data properties, well-formed strings)",
  policyTooComplex: `policy exceeds the complexity limits (nesting depth ${String(LIMITS.maxNestingDepth)}, ${String(LIMITS.maxChainOperators)} chained operators); split it`,
  schemaTooComplex: `schema exceeds the nesting depth limit of ${String(LIMITS.maxNestingDepth)}`,
} as const;

/**
 * Backends whose WASM instance trapped. A trap (stack overflow, out-of-bounds access) leaves
 * the process-wide instance in an undefined state, so it is never called again: every engine
 * over it denies until the process restarts.
 */
const poisonedBackends = new WeakSet<CedarPort>();

/**
 * WebAssembly traps surface as WebAssembly.RuntimeError (not typed without the DOM lib, so it
 * is matched by name) or as RangeError on stack exhaustion. Ordinary binding errors, e.g. on
 * an ill-formed string, do not poison the instance.
 */
function isBackendTrap(error: unknown): boolean {
  return error instanceof RangeError || (error instanceof Error && error.name === "RuntimeError");
}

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
  if (request.action !== "approveAdmission" && request.context.onBehalfOf !== undefined) {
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
  // Complexity limits run before any backend call: an over-deep source would trap the WASM.
  if (measureSource(bundle.schema, "schema").nestingDepth > LIMITS.maxNestingDepth) {
    return invalid([diagnostic("schema_error", MESSAGES.schemaTooComplex)]);
  }
  const tooComplex = Object.entries(bundle.policies)
    .filter(([, source]) => exceedsPolicyLimits(measureSource(source, "policy")))
    .map(([policyId]) => diagnostic("policy_too_complex", MESSAGES.policyTooComplex, { policyId }));
  if (tooComplex.length > 0) {
    return invalid(tooComplex);
  }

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
  const snapshot = snapshotPlainData(rawBundle);
  if (!snapshot.ok) {
    return invalid([diagnostic("invalid_bundle", MESSAGES.notPlainData, { path: snapshot.path })]);
  }
  const bundle = validationBundleSchema.safeParse(snapshot.value);
  if (!bundle.success) {
    return invalid(issuesToDiagnostics("invalid_bundle", bundle.error));
  }
  return validateBundle(cedar, bundle.data);
}

function authorize(cedar: CedarPort, rawRequest: unknown, rawBundle: unknown): AuthzDecision {
  // Judge a snapshot of the caller's own data, never live objects (no parser differential).
  const requestSnapshot = snapshotPlainData(rawRequest);
  if (!requestSnapshot.ok) {
    return deny([
      diagnostic("invalid_request", MESSAGES.notPlainData, { path: requestSnapshot.path }),
    ]);
  }
  const bundleSnapshot = snapshotPlainData(rawBundle);
  if (!bundleSnapshot.ok) {
    return deny([
      diagnostic("invalid_bundle", MESSAGES.notPlainData, { path: bundleSnapshot.path }),
    ]);
  }

  const request = authzRequestSchema.safeParse(requestSnapshot.value);
  if (!request.success) {
    return deny(issuesToDiagnostics("invalid_request", request.error));
  }
  const bundle = authorizationBundleSchema.safeParse(bundleSnapshot.value);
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

  // Do not trust the backend blindly: every reason must be a policy of this bundle, and an
  // allow must be justified by at least one policy.
  const policyIds = new Set(Object.keys(bundle.data.policies));
  const reasons = [...new Set(diagnostics.reason)].sort();
  if (!reasons.every((id) => policyIds.has(id)) || (decision === "allow" && reasons.length === 0)) {
    return deny([diagnostic("engine_error", MESSAGES.unexpectedAnswer)]);
  }
  return decision === "allow"
    ? { decision: "allow", reasons, errors: [] }
    : { decision: "deny", reasons, errors: [] };
}

/** Builds an engine over a Cedar port. Internal: tests inject faulty ports through it. */
export function createEngine(cedar: CedarPort): PolicyEngine {
  if (poisonedBackends.has(cedar)) {
    throw new Error(MESSAGES.poisoned);
  }
  const info: EngineInfo = Object.freeze({
    backend: "cedar",
    backendVersion: cedar.getCedarVersion(),
    languageVersion: cedar.getCedarLangVersion(),
  });

  return Object.freeze({
    info,
    authorize: (request: AuthzRequest, bundle: AuthorizationBundle): AuthzDecision => {
      if (poisonedBackends.has(cedar)) {
        return deny([diagnostic("engine_error", MESSAGES.poisoned)]);
      }
      try {
        return authorize(cedar, request, bundle);
      } catch (error: unknown) {
        if (isBackendTrap(error)) {
          poisonedBackends.add(cedar);
          return deny([diagnostic("engine_error", MESSAGES.poisoned)]);
        }
        return deny([diagnostic("engine_error", MESSAGES.engineError)]);
      }
    },
    validate: (bundle: ValidationBundle): ValidationResult => {
      if (poisonedBackends.has(cedar)) {
        return invalid([diagnostic("engine_error", MESSAGES.poisoned)]);
      }
      try {
        return validate(cedar, bundle);
      } catch (error: unknown) {
        if (isBackendTrap(error)) {
          poisonedBackends.add(cedar);
          return invalid([diagnostic("engine_error", MESSAGES.poisoned)]);
        }
        return invalid([diagnostic("engine_error", MESSAGES.engineError)]);
      }
    },
  });
}

/**
 * Creates the Policy Decision Point. The Cedar WASM module is loaded once per process and
 * shared by all engines. Rejects if the backend cannot be loaded or trapped earlier in this
 * process (a trapped instance is never reused; recovery requires a process restart).
 */
export async function createPolicyEngine(): Promise<PolicyEngine> {
  return createEngine(await loadCedar());
}
