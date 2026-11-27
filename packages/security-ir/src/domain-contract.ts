import { z } from "zod";

import { deepFreeze, isSafeText, safePath, snapshotPlain } from "./canonical";
import {
  acyclicOrder,
  type DomainDecl,
  domainById,
  DOMAIN_IDS,
  type DomainId,
  isDomainId,
  isFormallyVerifiable,
} from "./domains";

/**
 * One contract for every security domain: what the deployment claims about it. A profile is the
 * operator's declaration, not evidence — `domainCoverage` derives what it can and never promotes a
 * claim. The one claim this validator refuses outright is `proven` for a domain whose verification
 * method this package cannot discharge: PROVEN may not be asserted where no proof can be run.
 */

export const PROFILE_VERSION = "profile-v1";

/** Weakest first: a domain is as strong as its weakest requirement. */
export const DOMAIN_STATUSES = ["not_enforced", "specified", "enforced", "proven"] as const;

export type DomainStatus = (typeof DOMAIN_STATUSES)[number];

export const FAILURE_MODES = ["fail_closed", "fail_open"] as const;

export type FailureMode = (typeof FAILURE_MODES)[number];

export const APPLICABILITIES = ["applicable", "not_applicable"] as const;

export type Applicability = (typeof APPLICABILITIES)[number];

export type DomainRequirement = {
  readonly id: string;
  /** `| undefined` because the schema's optional field is what builds this value. */
  readonly owner?: string | undefined;
  readonly status: DomainStatus;
  /** Whether a release may go out while this requirement is unmet. */
  readonly mandatory: boolean;
  readonly traceId: string;
};

export type DomainRequirements = {
  readonly domainId: DomainId;
  readonly schemaVersion: string;
  readonly applicability: Applicability;
  readonly enforcementTarget: string;
  readonly verificationMethod: string;
  readonly requirements: readonly DomainRequirement[];
  readonly evidenceRefs: readonly string[];
  readonly failureMode: FailureMode;
  readonly dependencies: readonly DomainId[];
};

export type SecurityProfile = {
  readonly version: typeof PROFILE_VERSION;
  readonly irId: string;
  readonly domains: readonly DomainRequirements[];
};

export type ProfileErrorCode =
  "invalid_profile" | "unknown_domain" | "unresolved_dependency" | "cyclic_dependency";

export type ProfileFailure = {
  readonly ok: false;
  readonly code: ProfileErrorCode;
  readonly path: string;
};

export type ProfileValidation =
  { readonly ok: true; readonly profile: SecurityProfile } | ProfileFailure;

// --- Status order -------------------------------------------------------------------------------

function rankOf(status: DomainStatus): number {
  return DOMAIN_STATUSES.indexOf(status);
}

/** A domain is as strong as its weakest requirement; no requirements means nothing is claimed. */
export function profileStatusOf(domain: DomainRequirements): DomainStatus {
  return domain.requirements.reduce<DomainStatus>(
    (weakest, requirement) =>
      rankOf(requirement.status) < rankOf(weakest) ? requirement.status : weakest,
    domain.requirements.length === 0 ? "not_enforced" : "proven",
  );
}

// --- Schema ------------------------------------------------------------------------------------

const PROFILE_FIELDS: ReadonlySet<string> = new Set([
  "version",
  "irId",
  "domains",
  "domainId",
  "schemaVersion",
  "applicability",
  "enforcementTarget",
  "verificationMethod",
  "requirements",
  "evidenceRefs",
  "failureMode",
  "dependencies",
  "id",
  "owner",
  "status",
  "mandatory",
  "traceId",
]);

const safeText = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine((value) => isSafeText(value, false));

/** Not `z.enum(DOMAIN_IDS)`: an id outside the registry is `unknown_domain`, not a parse error. */
const domainRef = z.string().regex(/^[0-9]{2}$/);

const requirementSchema = z.strictObject({
  id: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/),
  owner: safeText(128).optional(),
  status: z.enum(DOMAIN_STATUSES),
  mandatory: z.boolean(),
  traceId: safeText(128),
});

const domainRequirementsSchema = z.strictObject({
  domainId: domainRef,
  schemaVersion: z
    .string()
    .min(1)
    .max(32)
    .regex(/^[a-z][a-z0-9.-]*$/),
  applicability: z.enum(APPLICABILITIES),
  enforcementTarget: safeText(128),
  verificationMethod: safeText(128),
  requirements: z.array(requirementSchema).max(64),
  evidenceRefs: z.array(safeText(256)).max(64),
  failureMode: z.enum(FAILURE_MODES),
  dependencies: z.array(domainRef).max(DOMAIN_IDS.length),
});

const profileSchema = z.strictObject({
  version: z.literal(PROFILE_VERSION),
  irId: z.string().regex(/^ir-[0-9a-f]{32}$/),
  domains: z.array(domainRequirementsSchema).max(DOMAIN_IDS.length),
});

function issuePath(issue: z.core.$ZodIssue): string {
  // zod 4 points an invalid discriminator at `kind` itself; older shapes point at the object.
  const tail: PropertyKey[] =
    issue.code === "unrecognized_keys"
      ? issue.keys.slice(0, 1)
      : issue.code === "invalid_union" && issue.path[issue.path.length - 1] !== "kind"
        ? ["kind"]
        : [];
  return safePath("profile", [...issue.path, ...tail], PROFILE_FIELDS);
}

function fail(code: ProfileErrorCode, segments: readonly PropertyKey[]): ProfileFailure {
  return { ok: false, code, path: safePath("profile", segments, PROFILE_FIELDS) };
}

// --- Invariants ---------------------------------------------------------------------------------

type ParsedProfile = z.infer<typeof profileSchema>;
type ParsedDomain = ParsedProfile["domains"][number];

function declarationOf(id: string): DomainDecl | undefined {
  return domainById(id);
}

function checkDomain(domain: ParsedDomain, index: number): ProfileFailure | undefined {
  const declared = declarationOf(domain.domainId);
  if (declared === undefined) {
    return fail("unknown_domain", ["domains", index, "domainId"]);
  }
  // A profile that renames where a domain is enforced, or how it is verified, describes another
  // model; the registry is the one being covered.
  if (domain.enforcementTarget !== declared.enforcementTarget) {
    return fail("invalid_profile", ["domains", index, "enforcementTarget"]);
  }
  if (domain.verificationMethod !== declared.verificationMethod) {
    return fail("invalid_profile", ["domains", index, "verificationMethod"]);
  }
  const seen = new Set<string>();
  for (const [position, requirement] of domain.requirements.entries()) {
    if (seen.has(requirement.id)) {
      return fail("invalid_profile", ["domains", index, "requirements", position, "id"]);
    }
    seen.add(requirement.id);
    if (requirement.status === "proven" && !isFormallyVerifiable(declared.id)) {
      // Honest status: PROVEN is reserved for the domains a formal check can discharge.
      return fail("invalid_profile", ["domains", index, "requirements", position, "status"]);
    }
    if (requirement.mandatory && domain.applicability === "not_applicable") {
      return fail("invalid_profile", ["domains", index, "requirements", position, "mandatory"]);
    }
  }
  return undefined;
}

function checkDependencies(parsed: ParsedProfile): ProfileFailure | undefined {
  const present = new Set(parsed.domains.map((domain) => domain.domainId));
  for (const [index, domain] of parsed.domains.entries()) {
    const declared = declarationOf(domain.domainId);
    const dependencies = new Set(domain.dependencies);
    for (const [position, dependency] of domain.dependencies.entries()) {
      if (declarationOf(dependency) === undefined) {
        return fail("unknown_domain", ["domains", index, "dependencies", position]);
      }
      if (!present.has(dependency)) {
        return fail("unresolved_dependency", ["domains", index, "dependencies", position]);
      }
    }
    // The model's coupling may not be under-declared: a profile cannot claim a domain stands
    // alone when the registry says it leans on another.
    for (const required of declared?.dependencies ?? []) {
      if (!dependencies.has(required)) {
        return fail("unresolved_dependency", ["domains", index, "dependencies"]);
      }
    }
  }
  const graph = new Map<string, readonly string[]>(
    parsed.domains.map((domain) => [domain.domainId, domain.dependencies]),
  );
  return acyclicOrder(graph) === undefined ? fail("cyclic_dependency", ["domains"]) : undefined;
}

function check(parsed: ParsedProfile): ProfileFailure | undefined {
  const seen = new Set<string>();
  for (const [index, domain] of parsed.domains.entries()) {
    if (seen.has(domain.domainId)) {
      return fail("invalid_profile", ["domains", index, "domainId"]);
    }
    seen.add(domain.domainId);
    const issue = checkDomain(domain, index);
    if (issue !== undefined) {
      return issue;
    }
  }
  return checkDependencies(parsed);
}

/**
 * Narrows the parsed ids to registry ids. Every id was checked by `check`, so `undefined` is
 * unreachable; it stays fail-closed rather than asserted.
 */
function narrow(parsed: ParsedProfile): SecurityProfile | undefined {
  const domains: DomainRequirements[] = [];
  for (const domain of parsed.domains) {
    const dependencies: DomainId[] = [];
    for (const dependency of domain.dependencies) {
      if (!isDomainId(dependency)) {
        return undefined;
      }
      dependencies.push(dependency);
    }
    if (!isDomainId(domain.domainId)) {
      return undefined;
    }
    domains.push({ ...domain, domainId: domain.domainId, dependencies });
  }
  return { version: parsed.version, irId: parsed.irId, domains };
}

/**
 * Untrusted profile → its validated form, or a fixed code with a value-free path. Never throws.
 * The order mirrors `validateIR`: plain-data snapshot, strict schema, then invariants.
 */
export function validateProfile(input: unknown): ProfileValidation {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return fail("invalid_profile", snapshot.path);
    }
    const parsed = profileSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return {
        ok: false,
        code: "invalid_profile",
        path: issue === undefined ? "profile" : issuePath(issue),
      };
    }
    const issue = check(parsed.data);
    if (issue !== undefined) {
      return issue;
    }
    const profile = narrow(parsed.data);
    return profile === undefined
      ? fail("invalid_profile", [])
      : { ok: true, profile: deepFreeze(profile) };
  } catch {
    return fail("invalid_profile", []);
  }
}
