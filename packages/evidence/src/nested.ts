import { signedCheckpointSchema } from "@mcpshield/audit";
import {
  type Attestations,
  COVERAGE_VERSION,
  DOMAIN_PRIORITIES,
  DOMAIN_STATUSES,
  type DomainId,
  EVIDENCE_CODES,
  isDomainId,
  isFormallyVerifiable,
  signedPolicyVersionSchema,
  signedToolManifestSchema,
} from "@mcpshield/security-ir";
import { z } from "zod";

import { verifyCheckpoint } from "./checkpoint-verify";
import { verifyPolicyVersion } from "./policy-version-verify";
import { jsonValueSchema } from "./seal";
import { verifyToolManifest } from "./tool-manifest-verify";
import {
  ATTESTATION_BACKING,
  type BackedAttestationKey,
  IR_BOUND_SECTIONS,
  type IrBoundSection,
  NESTED_SECTIONS,
  type NestedSection,
  type Verifier,
} from "./types";

/**
 * The rules a nested passport adds, in one place because `sealPassportV2` and `verifyPassport`
 * must apply exactly the same ones: seal refuses what verify would refuse, and the only way to
 * keep that true as the code changes is for both to call the same functions.
 *
 * Three questions are asked of the nested half of a passport:
 *
 *   1. does each artefact that is present verify under the operator's key (its own verifier, its
 *      own domain prefix — this module adds no cryptography);
 *   2. does each artefact that names a policy name *this* passport's policy;
 *   3. is every attestation that could be backed by an artefact actually backed by one.
 *
 * The third is the step's substance. Before it, `domainCoverage` read `{bound, verified}` as the
 * caller's word, which is all security-ir can do — it may not depend on this package, so it
 * cannot check a signature. A passport is the one place where the flag and the document meet, so
 * it is the one place the flag can stop being believed.
 */

// --- Schemas for the sections v2 adds -----------------------------------------------------------

const DOMAIN_ID = /^[0-9]{2}$/;
const CONTENT_ID = /^[a-z-]+-[0-9a-f]{32}$/;

/**
 * Strict where this module reads the coverage (the honest-status guard needs `domainId` and
 * `status`), plain JSON where it only compares: the comparison against a freshly derived report
 * is what rejects a malformed coverage, and a second copy of the invariant report's shape would
 * only drift from security-ir's. `coverage.test.ts`'s real output is parsed by this schema in
 * `seal-v2.test.ts`, so drift fails a test rather than passing silently.
 */
export const coverageSchema = z.strictObject({
  version: z.literal(COVERAGE_VERSION),
  registryId: z.string().regex(CONTENT_ID),
  irId: z.string().regex(CONTENT_ID),
  domains: z
    .array(
      z.strictObject({
        domainId: z.string().regex(DOMAIN_ID),
        slug: z.string().min(1).max(128),
        priority: z.enum(DOMAIN_PRIORITIES),
        status: z.enum(DOMAIN_STATUSES),
        backedBy: z.array(z.enum(EVIDENCE_CODES)).max(EVIDENCE_CODES.length),
      }),
    )
    .min(1)
    .max(64),
  invariants: jsonValueSchema,
  byStatus: jsonValueSchema,
  byPriority: jsonValueSchema,
  deployGate: z.enum(["clear", "blocked"]),
  blockers: jsonValueSchema,
});

const attestationHalves = z.strictObject({ bound: z.boolean(), verified: z.boolean() });

/** The same five keys `domainCoverage` accepts; `satisfies` makes a drift a typecheck failure. */
export const attestationsSchema = z.strictObject({
  toolManifest: attestationHalves.optional(),
  auditIntegrity: attestationHalves.optional(),
  resourceResilience: attestationHalves.optional(),
  controlPlaneIntegrity: attestationHalves.optional(),
  identityIntegrity: attestationHalves.optional(),
}) satisfies z.ZodType<Attestations>;

/** The nested artefacts, each parsed by the very schema its own verifier parses. */
export const nestedSchemas = Object.freeze({
  toolManifest: signedToolManifestSchema,
  checkpoint: signedCheckpointSchema,
  policyVersion: signedPolicyVersionSchema,
} as const satisfies Readonly<Record<NestedSection, z.ZodType>>);

// --- 1. Nested signatures -----------------------------------------------------------------------

/** Which nested sections are present and verified, plus a fixed sub-code for each that is not. */
export type NestedVerification = {
  readonly verified: Readonly<Record<NestedSection, boolean>>;
  /** `detail` is the nested verifier's own fixed code, never data from the artefact. */
  readonly failures: readonly { readonly section: NestedSection; readonly detail: string }[];
};

type NestedSections = Readonly<Partial<Record<NestedSection, unknown>>>;

/** What a nested verifier answers: a verdict and failures that are either codes or coded objects. */
type NestedReport = {
  readonly valid: boolean;
  readonly failures: readonly (string | { readonly code: string })[];
};

/**
 * One verifier per section, as a table rather than a chain of conditions. A section added without
 * a verifier is then a typecheck failure, instead of quietly falling through to whichever verifier
 * the last branch happened to name — a wrong verifier can answer `valid` for the wrong reasons.
 */
const NESTED_VERIFIERS = Object.freeze({
  toolManifest: (artefact: unknown, verifier: Verifier): NestedReport =>
    verifyToolManifest(artefact, { verifier }),
  checkpoint: (artefact: unknown, verifier: Verifier): NestedReport =>
    verifyCheckpoint(artefact, { verifier }),
  policyVersion: (artefact: unknown, verifier: Verifier): NestedReport =>
    verifyPolicyVersion(artefact, { verifier }),
} as const satisfies Readonly<Record<NestedSection, (a: unknown, v: Verifier) => NestedReport>>);

/**
 * Each present artefact through its own verifier. An absent section is not a failure here — the
 * passport is allowed to carry fewer proofs than it could — it is a failure only where an
 * attestation claimed it (see `unbackedAttestations`).
 */
export function verifyNestedSections(
  sections: NestedSections,
  verifier: Verifier,
): NestedVerification {
  const verified: Record<NestedSection, boolean> = {
    toolManifest: false,
    checkpoint: false,
    policyVersion: false,
  };
  const failures: { section: NestedSection; detail: string }[] = [];
  for (const section of NESTED_SECTIONS) {
    const artefact = sections[section];
    if (artefact === undefined) {
      continue;
    }
    const report = NESTED_VERIFIERS[section](artefact, verifier);
    if (report.valid) {
      verified[section] = true;
    } else {
      const [first] = report.failures;
      const detail = typeof first === "string" ? first : (first?.code ?? "invalid");
      failures.push({ section, detail });
    }
  }
  return Object.freeze({ verified: Object.freeze(verified), failures: Object.freeze(failures) });
}

// --- 2. Binding to this passport's policy -------------------------------------------------------

/**
 * The sections that name a policy must name this one. Both halves are checked where both exist:
 * the content address alone would admit a different compilation of the same policy, and the
 * bundle digest alone would admit a manifest written for a different policy that happens to
 * compile to the same bundle.
 */
export function nestedIrMismatches(
  sections: NestedSections,
  binding: { readonly irId: string; readonly cedarDigest: string },
): readonly IrBoundSection[] {
  const mismatched: IrBoundSection[] = [];
  const manifest = nestedSchemas.toolManifest.safeParse(sections.toolManifest);
  if (manifest.success) {
    const { spec } = manifest.data;
    if (spec.irId !== binding.irId || spec.cedarBundleDigest !== binding.cedarDigest) {
      mismatched.push("toolManifest");
    }
  }
  const version = nestedSchemas.policyVersion.safeParse(sections.policyVersion);
  if (version.success) {
    const { record } = version.data;
    // The register stores the address's 32 hex digits without the `ir-` prefix the manifest keeps.
    const bare = binding.irId.startsWith("ir-") ? binding.irId.slice("ir-".length) : binding.irId;
    if (record.irHash !== bare || record.bundleDigest !== binding.cedarDigest) {
      mismatched.push("policyVersion");
    }
  }
  return Object.freeze(mismatched);
}

/** The order findings are reported in, so two runs of the same passport read the same. */
export const IR_BOUND_ORDER: readonly IrBoundSection[] = IR_BOUND_SECTIONS;

// --- 3. Attestations that must be backed --------------------------------------------------------

/**
 * An own data property whose value is the literal `true` — the rule security-ir applies to the
 * same object. A getter, an inherited flag or a truthy non-boolean attests nothing, here as
 * there, so a hostile or merely sloppy producer cannot earn a domain with a clever object.
 */
function isOwnTrue(holder: unknown, key: string): boolean {
  if (typeof holder !== "object" || holder === null) {
    return false;
  }
  return Object.getOwnPropertyDescriptor(holder, key)?.value === true;
}

/** Whether an attestation stands: present, and both halves literally `true`. */
export function standsAttested(attestations: unknown, key: string): boolean {
  if (typeof attestations !== "object" || attestations === null) {
    return false;
  }
  const half: unknown = Object.getOwnPropertyDescriptor(attestations, key)?.value;
  return isOwnTrue(half, "bound") && isOwnTrue(half, "verified");
}

/**
 * The attestations claimed without the signed artefact that settles them. `identityIntegrity` and
 * `resourceResilience` are not in the table and are never reported: they have no document, and
 * demanding one would make an honest passport unsealable.
 */
export function unbackedAttestations(
  attestations: unknown,
  verified: Readonly<Record<NestedSection, boolean>>,
): readonly BackedAttestationKey[] {
  const unbacked: BackedAttestationKey[] = [];
  for (const key of Object.keys(ATTESTATION_BACKING) as BackedAttestationKey[]) {
    if (standsAttested(attestations, key) && !verified[ATTESTATION_BACKING[key]]) {
      unbacked.push(key);
    }
  }
  return Object.freeze(unbacked);
}

// --- 4. Honest status ---------------------------------------------------------------------------

/**
 * The domains a recorded coverage calls `proven` although only the four built layers can be. This
 * is the forgery the passport exists to refuse: `proven` means a lattice was exhausted by the
 * prover, and no signature, test or declaration may read as that.
 *
 * A status on an id outside the registry is not reported here — the report a verifier re-derives
 * always holds exactly the registry's domains, so such a passport is already a `coverage_mismatch`.
 */
export function dishonestlyProvenDomains(coverage: unknown): readonly DomainId[] {
  if (typeof coverage !== "object" || coverage === null) {
    return [];
  }
  const domains: unknown = Object.getOwnPropertyDescriptor(coverage, "domains")?.value;
  if (!Array.isArray(domains)) {
    return [];
  }
  const dishonest: DomainId[] = [];
  for (const entry of domains) {
    if (typeof entry !== "object" || entry === null) {
      continue;
    }
    const status: unknown = Object.getOwnPropertyDescriptor(entry, "status")?.value;
    const domainId: unknown = Object.getOwnPropertyDescriptor(entry, "domainId")?.value;
    if (
      status === "proven" &&
      typeof domainId === "string" &&
      isDomainId(domainId) &&
      !isFormallyVerifiable(domainId)
    ) {
      dishonest.push(domainId);
    }
  }
  return Object.freeze(dishonest);
}
