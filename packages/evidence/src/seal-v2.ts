import {
  canonicalJson,
  contentId,
  crossLayerCheck,
  domainCoverage,
  validateIR,
} from "@mcpshield/security-ir";
import { z } from "zod";

import {
  attacksRecordSchema,
  cedarDigestOf,
  checkAttackBinding,
  checkAttacks,
  isStrictIsoInstant,
} from "./attacks";
import {
  attestationsSchema,
  coverageSchema,
  dishonestlyProvenDomains,
  IR_BOUND_ORDER,
  nestedIrMismatches,
  nestedSchemas,
  unbackedAttestations,
  verifyNestedSections,
} from "./nested";
import {
  consistencySchema,
  LAYER_KEYS,
  layersSchema,
  rederiveLayers,
  requirementSchema,
  sameCanonical,
  sha256Hex,
} from "./seal";
import { freezeDeep, snapshotPlain } from "./snapshot";
import {
  type Clock,
  NESTED_SECTIONS,
  type NestedSection,
  type PassportDigestsV2,
  type PassportSectionV2,
  type PassportV2,
  type SealResultV2,
  type Signer,
  type Verifier,
} from "./types";

/**
 * Sealing a `passport-v2`: the producer's own artefacts plus the four signed documents this
 * repository already issues, in one file. Everything v1 checked before signing is still checked,
 * and four things are added — the coverage must be the one the open compiler derives, each nested
 * artefact must verify, each must name this policy, and each attestation that a document could
 * settle must have that document. The rule is unchanged: never sign what a verifier would reject.
 *
 * The dependencies differ from v1 deliberately. A v2 seal needs a `verifier` as well as a
 * `signer`, because the `Signer` port exposes no public key and a producer that cannot check its
 * own nested artefacts would be attaching them on faith. Making the verifier optional on one
 * shared entry point would let a caller skip the nested checks by omitting it — the shape this
 * project refuses — so v2 has its own door, and v1 keeps its exact signature and semantics.
 */

export const PASSPORT_V2_VERSION = "passport-v2";
/** Not a prefix of any other signing domain in the system, and none is a prefix of it. */
export const ROOT_DOMAIN_V2 = "mcpshield-evidence/passport-v2\n";

const KEY_ID = /^[0-9a-f]{32}$/;

/** The sections every v2 passport carries. The nested three are optional and come after. */
export const PASSPORT_V2_SECTIONS = [
  "requirement",
  "ir",
  "layers",
  "consistency",
  "attacks",
  "coverage",
  "attestations",
] as const satisfies readonly PassportSectionV2[];

const inputSchemaV2 = z.strictObject({
  version: z.literal(PASSPORT_V2_VERSION),
  requirement: requirementSchema,
  ir: z.unknown(),
  layers: layersSchema,
  consistency: consistencySchema,
  attacks: attacksRecordSchema,
  coverage: coverageSchema,
  attestations: attestationsSchema,
  toolManifest: nestedSchemas.toolManifest.exactOptional(),
  checkpoint: nestedSchemas.checkpoint.exactOptional(),
  policyVersion: nestedSchemas.policyVersion.exactOptional(),
});

/**
 * SHA-256 of the canonical JSON of each section. A nested section gets a digest exactly when it
 * is present: a digest for a section the file does not carry would describe a document that does
 * not exist, and a missing digest for one it does carry would leave that section unsigned.
 */
export function sectionDigestsV2(
  sections: Readonly<Record<(typeof PASSPORT_V2_SECTIONS)[number], unknown>> &
    Readonly<Partial<Record<NestedSection, unknown>>>,
): PassportDigestsV2 {
  const digests: Record<string, string> = {};
  for (const section of PASSPORT_V2_SECTIONS) {
    digests[section] = sha256Hex(canonicalJson(sections[section]));
  }
  for (const section of NESTED_SECTIONS) {
    const value = sections[section];
    if (value !== undefined) {
      digests[section] = sha256Hex(canonicalJson(value));
    }
  }
  return digests as PassportDigestsV2;
}

/** The bytes under a v2 signature: its own domain, then the same four fields v1 signs. */
export function rootMessageV2(core: {
  readonly version: string;
  readonly producedAt: string;
  readonly irId: string;
  readonly digests: PassportDigestsV2;
}): Uint8Array {
  return new Uint8Array(
    Buffer.from(
      ROOT_DOMAIN_V2 +
        canonicalJson({
          version: core.version,
          producedAt: core.producedAt,
          irId: core.irId,
          digests: core.digests,
        }),
      "utf8",
    ),
  );
}

/** Seals a v2 passport. Never throws; the result is frozen. */
export function sealPassportV2(
  input: unknown,
  deps: { readonly signer: Signer; readonly verifier: Verifier; readonly clock: Clock },
): SealResultV2 {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_input" };
    }
    const parsed = inputSchemaV2.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_input" };
    }
    const validated = validateIR(parsed.data.ir);
    if (!validated.ok) {
      return { ok: false, code: "invalid_ir" };
    }
    const { requirement, layers, consistency, attacks, coverage, attestations } = parsed.data;
    const ir = validated.ir;
    const irId = contentId("ir", ir);

    // --- Everything v1 proves before signing ---
    if (!consistency.consistent || !consistency.fullyEnforced || !attacks.passed) {
      return { ok: false, code: "not_provable" };
    }
    const rederived = rederiveLayers(ir);
    if (
      rederived.failed.length > 0 ||
      LAYER_KEYS.some((key) => !sameCanonical(rederived.layers[key], layers[key]))
    ) {
      return { ok: false, code: "not_provable" };
    }
    const report = crossLayerCheck(ir, rederived.layers);
    if (!report.consistent || !report.fullyEnforced || !sameCanonical(report, consistency)) {
      return { ok: false, code: "not_provable" };
    }
    const cedarDigest = cedarDigestOf(rederived.layers.cedar);
    const binding = { irId, cedarDigest };
    if (checkAttacks(attacks).length > 0 || checkAttackBinding(attacks, binding).length > 0) {
      return { ok: false, code: "not_provable" };
    }

    // --- The coverage must be the one the open compiler derives from this IR and these flags ---
    // Honesty first, because it is the sharper diagnosis: a coverage that calls a domain `proven`
    // which nothing can prove is named as that, and only a merely wrong one falls through to the
    // comparison. Checked the other way round the precise code would be unreachable, since the
    // report a comparison accepts is by construction the honest one.
    const [dishonest] = dishonestlyProvenDomains(coverage);
    if (dishonest !== undefined) {
      return { ok: false, code: `coverage_dishonest:${dishonest}` };
    }
    const derived = domainCoverage(ir, undefined, { attestations });
    if (!derived.ok || !sameCanonical(derived.report, coverage)) {
      return { ok: false, code: "coverage_mismatch" };
    }

    // --- The nested half ---
    const sections = {
      ...(parsed.data.toolManifest === undefined ? {} : { toolManifest: parsed.data.toolManifest }),
      ...(parsed.data.checkpoint === undefined ? {} : { checkpoint: parsed.data.checkpoint }),
      ...(parsed.data.policyVersion === undefined
        ? {}
        : { policyVersion: parsed.data.policyVersion }),
    };
    const nested = verifyNestedSections(sections, deps.verifier);
    const [unverified] = nested.failures;
    if (unverified !== undefined) {
      return { ok: false, code: `nested_unverified:${unverified.section}` };
    }
    const mismatches = nestedIrMismatches(sections, binding);
    const mismatch = IR_BOUND_ORDER.find((section) => mismatches.includes(section));
    if (mismatch !== undefined) {
      return { ok: false, code: `nested_ir_mismatch:${mismatch}` };
    }
    const [unbacked] = unbackedAttestations(attestations, nested.verified);
    if (unbacked !== undefined) {
      return { ok: false, code: `attestation_unbacked:${unbacked}` };
    }

    // --- Date, digests, signature ---
    const now = deps.clock.now();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      return { ok: false, code: "invalid_clock" };
    }
    const producedAt = now.toISOString();
    if (!isStrictIsoInstant(producedAt)) {
      return { ok: false, code: "invalid_clock" };
    }
    let digests: PassportDigestsV2;
    try {
      digests = sectionDigestsV2({
        requirement,
        ir,
        layers,
        consistency,
        attacks,
        coverage,
        attestations,
        ...sections,
      });
    } catch {
      return { ok: false, code: "non_canonicalizable" };
    }
    if (!KEY_ID.test(deps.signer.keyId)) {
      return { ok: false, code: "signing_failed" };
    }
    let signature: Uint8Array;
    try {
      signature = deps.signer.sign(
        rootMessageV2({ version: PASSPORT_V2_VERSION, producedAt, irId, digests }),
      );
    } catch {
      return { ok: false, code: "signing_failed" };
    }
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      return { ok: false, code: "signing_failed" };
    }
    const passport: PassportV2 = {
      version: PASSPORT_V2_VERSION,
      requirement,
      ir,
      irId,
      layers: layers as PassportV2["layers"],
      consistency: consistency as PassportV2["consistency"],
      attacks,
      coverage: derived.report,
      attestations,
      ...sections,
      producedAt,
      digests,
      signature: {
        algorithm: "ed25519",
        keyId: deps.signer.keyId,
        value: Buffer.from(signature).toString("base64"),
      },
    };
    return { ok: true, passport: freezeDeep(passport) };
  } catch {
    // The same code v1's outer catch answers with, so a caller handles both doors identically.
    return { ok: false, code: "invalid_input" };
  }
}
