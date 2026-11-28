import {
  contentId,
  crossLayerCheck,
  domainCoverage,
  drainThenable,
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
  PASSPORT_SECTIONS,
  PASSPORT_VERSION,
  rederiveLayers,
  requirementSchema,
  rootMessage,
  sameCanonical,
  sectionDigests,
} from "./seal";
import {
  PASSPORT_V2_SECTIONS,
  PASSPORT_V2_VERSION,
  rootMessageV2,
  sectionDigestsV2,
} from "./seal-v2";
import { snapshotPlain } from "./snapshot";
import {
  type Failure,
  NESTED_SECTIONS,
  type NestedSection,
  type PassportDigests,
  type PassportDigestsV2,
  type Verifier,
  type VerifyReport,
} from "./types";

/**
 * Proof-carrying verification. The verifier trusts nothing the producer recorded: it checks the
 * signature over a root it recomputes from the sections, recomputes the IR's content address,
 * re-derives the four layers from the IR with the open compiler, re-runs the cross-layer check
 * and compares each result with what the passport claims. Deny-by-default: one failure makes the
 * passport invalid; after the schema check every independent failure is reported. Never throws.
 *
 * A `passport-v2` is verified by the same door and adds the nested half: the coverage of the 25
 * domains must be the report the open `domainCoverage` derives from the recorded IR and the
 * recorded attestations, each nested signed artefact must verify under the same key, each must
 * name this policy, and — the point of the version — an attestation that a signed document could
 * settle is accepted only when that document is here and verified. `identityIntegrity` and
 * `resourceResilience` have no such document and stay the producer's word; the passport records
 * them as that rather than as something checked.
 *
 * The branch is the exact literal `"passport-v2"`. Anything else takes the v1 path, whose strict
 * schema admits only `"passport-v1"`, so neither version can be read under the other's rules and
 * a v1 passport verifies exactly as it did before this version existed.
 */

const HEX_64 = /^[0-9a-f]{64}$/;
const BASE64_64_BYTES = /^[A-Za-z0-9+/]{86}==$/;
const IR_ADDRESS = /^ir-[0-9a-f]{32}$/;

const digestsSchema = z.strictObject({
  requirement: z.string().regex(HEX_64),
  ir: z.string().regex(HEX_64),
  layers: z.string().regex(HEX_64),
  consistency: z.string().regex(HEX_64),
  attacks: z.string().regex(HEX_64),
});

const signatureSchema = z
  .strictObject({
    algorithm: z.literal("ed25519"),
    keyId: z.string().regex(/^[0-9a-f]{32}$/),
    value: z.string().regex(BASE64_64_BYTES),
  })
  .exactOptional();

const passportSchema = z.strictObject({
  version: z.literal(PASSPORT_VERSION),
  requirement: requirementSchema,
  ir: z.unknown(),
  irId: z.string().regex(IR_ADDRESS),
  layers: layersSchema,
  consistency: consistencySchema,
  attacks: attacksRecordSchema,
  producedAt: z.string().refine(isStrictIsoInstant),
  digests: digestsSchema,
  signature: signatureSchema,
});

const digestsSchemaV2 = z.strictObject({
  requirement: z.string().regex(HEX_64),
  ir: z.string().regex(HEX_64),
  layers: z.string().regex(HEX_64),
  consistency: z.string().regex(HEX_64),
  attacks: z.string().regex(HEX_64),
  coverage: z.string().regex(HEX_64),
  attestations: z.string().regex(HEX_64),
  toolManifest: z.string().regex(HEX_64).exactOptional(),
  checkpoint: z.string().regex(HEX_64).exactOptional(),
  policyVersion: z.string().regex(HEX_64).exactOptional(),
});

const passportSchemaV2 = z.strictObject({
  version: z.literal(PASSPORT_V2_VERSION),
  requirement: requirementSchema,
  ir: z.unknown(),
  irId: z.string().regex(IR_ADDRESS),
  layers: layersSchema,
  consistency: consistencySchema,
  attacks: attacksRecordSchema,
  coverage: coverageSchema,
  attestations: attestationsSchema,
  toolManifest: nestedSchemas.toolManifest.exactOptional(),
  checkpoint: nestedSchemas.checkpoint.exactOptional(),
  policyVersion: nestedSchemas.policyVersion.exactOptional(),
  producedAt: z.string().refine(isStrictIsoInstant),
  digests: digestsSchemaV2,
  signature: signatureSchema,
});

/** The 64 signature bytes, only if `value` is their one canonical base64 spelling. */
function decodeSignature(value: string): Uint8Array | undefined {
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 64 && bytes.toString("base64") === value
    ? new Uint8Array(bytes)
    : undefined;
}

/**
 * The signature over a root recomputed from the sections, so tampering with a section breaks the
 * signature rather than merely disagreeing with a field. The port's answer is read as `unknown`:
 * a truthy non-boolean from a sloppy verifier is no acceptance, and a rejected promise nobody
 * observes would exit the process, turning a deny into a crash — so it is drained either way.
 */
function acceptsSignature(
  signature: { readonly keyId: string; readonly value: string },
  message: Uint8Array,
  verifier: Verifier,
): boolean {
  const bytes = decodeSignature(signature.value);
  const answer: unknown =
    bytes !== undefined && signature.keyId === verifier.keyId
      ? verifier.verify(message, bytes)
      : false;
  drainThenable(answer);
  return answer === true;
}

/** What the policy half of a passport yields when it holds up: the binding nested artefacts need. */
type PolicyBinding = { readonly irId: string; readonly cedarDigest: string };

/**
 * The checks both versions share: the IR is canonical and addressed as recorded, the four layers
 * are the ones the open compiler lowers, the cross-layer report is the one it computes and says
 * the policy is consistent and fully enforced, and the recorded attack run was aimed at this IR
 * and this Cedar bundle. Returns the binding when it could be computed, so a caller can go on to
 * check documents against this policy.
 */
function checkPolicyCore(
  passport: {
    readonly ir: unknown;
    readonly irId: string;
    readonly layers: Readonly<Record<string, unknown>>;
    readonly consistency: unknown;
    readonly attacks: Parameters<typeof checkAttacks>[0];
  },
  fail: (code: Failure["code"], detail: string) => void,
  push: (failures: readonly Failure[]) => void,
): PolicyBinding | undefined {
  const validated = validateIR(passport.ir);
  if (!validated.ok) {
    fail("invalid_ir", "ir");
    return undefined;
  }
  const ir = validated.ir;
  if (!sameCanonical(ir, passport.ir)) {
    fail("invalid_ir", "not_canonical");
  }
  const irId = contentId("ir", ir);
  if (irId !== passport.irId) {
    fail("ir_address_mismatch", "irId");
  }

  const { layers, failed } = rederiveLayers(ir);
  for (const key of LAYER_KEYS) {
    if (failed.includes(key) || !sameCanonical(layers[key], passport.layers[key])) {
      fail(`layer_mismatch:${key}`, key);
    }
  }
  if (failed.length > 0) {
    fail("not_consistent", "lowering_failed");
    return undefined;
  }

  const report = crossLayerCheck(ir, layers);
  if (!sameCanonical(report, passport.consistency)) {
    fail("consistency_mismatch", "consistency");
  }
  if (!report.consistent) {
    fail("not_consistent", "consistency");
  }
  if (!report.fullyEnforced) {
    fail("not_fully_enforced", "consistency");
  }
  const cedarDigest = cedarDigestOf(layers.cedar);
  push(checkAttackBinding(passport.attacks, { irId, cedarDigest }));
  return { irId, cedarDigest };
}

/** Deduplicated in order of discovery: one defect is one finding, however many paths reach it. */
function reportOf(failures: readonly Failure[]): VerifyReport {
  const unique = [
    ...new Map(
      failures.map((failure) => [`${failure.code}\u0000${failure.detail}`, failure]),
    ).values(),
  ];
  return { valid: unique.length === 0, failures: unique };
}

/** Verifies a passport against the IR it carries and the given public key. Never throws. */
export function verifyPassport(
  input: unknown,
  deps: { readonly verifier: Verifier },
): VerifyReport {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { valid: false, failures: [{ code: "invalid_passport", detail: "not_plain_data" }] };
    }
    const document = snapshot.value;
    const version: unknown =
      typeof document === "object" && document !== null
        ? Object.getOwnPropertyDescriptor(document, "version")?.value
        : undefined;
    return version === PASSPORT_V2_VERSION
      ? verifyV2(document, deps.verifier)
      : verifyV1(document, deps.verifier);
  } catch {
    return { valid: false, failures: [{ code: "verify_error", detail: "exception" }] };
  }
}

function verifyV1(document: unknown, verifier: Verifier): VerifyReport {
  const failures: Failure[] = [];
  const fail = (code: Failure["code"], detail: string): void => {
    failures.push({ code, detail });
  };
  const push = (found: readonly Failure[]): void => {
    failures.push(...found);
  };

  const parsed = passportSchema.safeParse(document);
  if (!parsed.success) {
    return { valid: false, failures: [{ code: "invalid_passport", detail: "schema" }] };
  }
  const passport = parsed.data;

  let recomputed: PassportDigests | undefined;
  try {
    recomputed = sectionDigests({
      requirement: passport.requirement,
      ir: passport.ir,
      layers: passport.layers,
      consistency: passport.consistency,
      attacks: passport.attacks,
    });
  } catch {
    fail("invalid_passport", "non_canonicalizable");
  }
  if (passport.signature === undefined) {
    fail("unsigned", "signature");
  } else if (recomputed !== undefined) {
    const message = rootMessage({
      version: passport.version,
      producedAt: passport.producedAt,
      irId: passport.irId,
      digests: recomputed,
    });
    if (!acceptsSignature(passport.signature, message, verifier)) {
      fail("bad_signature", "signature");
    }
  }

  checkPolicyCore(passport, fail, push);

  if (recomputed !== undefined) {
    for (const section of PASSPORT_SECTIONS) {
      if (recomputed[section] !== passport.digests[section]) {
        fail("digest_mismatch", section);
      }
    }
  }
  push(checkAttacks(passport.attacks));
  return reportOf(failures);
}

function verifyV2(document: unknown, verifier: Verifier): VerifyReport {
  const failures: Failure[] = [];
  const fail = (code: Failure["code"], detail: string): void => {
    failures.push({ code, detail });
  };
  const push = (found: readonly Failure[]): void => {
    failures.push(...found);
  };

  const parsed = passportSchemaV2.safeParse(document);
  if (!parsed.success) {
    return { valid: false, failures: [{ code: "invalid_passport", detail: "schema" }] };
  }
  const passport = parsed.data;
  const sections: Readonly<Partial<Record<NestedSection, unknown>>> = {
    ...(passport.toolManifest === undefined ? {} : { toolManifest: passport.toolManifest }),
    ...(passport.checkpoint === undefined ? {} : { checkpoint: passport.checkpoint }),
    ...(passport.policyVersion === undefined ? {} : { policyVersion: passport.policyVersion }),
  };

  // A nested digest is present exactly when its section is: a digest for a section the file does
  // not carry describes a document that does not exist, and a section without one is unsigned.
  // Reported rather than fatal, like every finding after the schema — a document edited this way
  // usually has more wrong with it, and an operator should see all of it. Each later check reads
  // the sections and the digests independently, so none of them depends on this holding.
  for (const section of NESTED_SECTIONS) {
    if ((sections[section] === undefined) !== (passport.digests[section] === undefined)) {
      fail("invalid_passport", "digest_presence");
    }
  }

  let recomputed: PassportDigestsV2 | undefined;
  try {
    recomputed = sectionDigestsV2({
      requirement: passport.requirement,
      ir: passport.ir,
      layers: passport.layers,
      consistency: passport.consistency,
      attacks: passport.attacks,
      coverage: passport.coverage,
      attestations: passport.attestations,
      ...sections,
    });
  } catch {
    fail("invalid_passport", "non_canonicalizable");
  }
  if (passport.signature === undefined) {
    fail("unsigned", "signature");
  } else if (recomputed !== undefined) {
    const message = rootMessageV2({
      version: passport.version,
      producedAt: passport.producedAt,
      irId: passport.irId,
      digests: recomputed,
    });
    if (!acceptsSignature(passport.signature, message, verifier)) {
      fail("bad_signature", "signature");
    }
  }

  const binding = checkPolicyCore(passport, fail, push);

  if (recomputed !== undefined) {
    for (const section of PASSPORT_V2_SECTIONS) {
      if (recomputed[section] !== passport.digests[section]) {
        fail("digest_mismatch", section);
      }
    }
    for (const section of NESTED_SECTIONS) {
      if (recomputed[section] !== passport.digests[section]) {
        fail("digest_mismatch", section);
      }
    }
  }
  push(checkAttacks(passport.attacks));

  // The coverage is derived again from the recorded IR and the recorded attestations. The flags
  // go in exactly as recorded: whether each was earned is the separate question below, so one
  // defect stays one finding instead of surfacing as a coverage that does not reproduce.
  if (binding !== undefined) {
    const derived = domainCoverage(passport.ir, undefined, {
      attestations: passport.attestations,
    });
    if (!derived.ok || !sameCanonical(derived.report, passport.coverage)) {
      fail("coverage_mismatch", "coverage");
    }
  }
  for (const domainId of dishonestlyProvenDomains(passport.coverage)) {
    fail(`coverage_dishonest:${domainId}`, "status");
  }

  const nested = verifyNestedSections(sections, verifier);
  for (const failure of nested.failures) {
    fail(`nested_bad_signature:${failure.section}`, failure.detail);
  }
  if (binding !== undefined) {
    const mismatches = nestedIrMismatches(sections, binding);
    for (const section of IR_BOUND_ORDER) {
      if (mismatches.includes(section)) {
        fail(`nested_ir_mismatch:${section}`, section);
      }
    }
  }
  for (const key of unbackedAttestations(passport.attestations, nested.verified)) {
    fail(`attestation_unbacked:${key}`, key);
  }

  return reportOf(failures);
}
