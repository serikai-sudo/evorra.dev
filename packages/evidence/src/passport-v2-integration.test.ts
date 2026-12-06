import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { createSecurityGate } from "@mcpshield/security-gate";
import {
  type Attestations,
  buildToolManifest,
  canonicalDigest,
  canonicalJson,
  contentId,
  domainCoverage,
} from "@mcpshield/security-ir";
import { beforeAll, describe, expect, it } from "vitest";

import { cedarDigestOf, projectAttacks } from "./attacks";
import { exportPassport, parsePassport, SECTION_ORDER_V2 } from "./passport-file";
import { sealPassportV2 } from "./seal-v2";
import {
  artifactsOf,
  ATTESTED,
  FIXED_CLOCK,
  liftOrThrow,
  nestedOf,
  NORTH_STAR_BINDINGS,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  northStarTarget,
  resealForgedV2,
  scriptedModel,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import type { PassportV2 } from "./types";
import { verifyPassport } from "./verify";

/**
 * The whole chain with the real components, now nested: policy-compiler (scripted model) →
 * liftToIR → four lowerings → crossLayerCheck → security-gate (20 attacks against the real
 * composition) → buildToolManifest → sealToolManifest → sealCheckpoint → sealPolicyVersion →
 * domainCoverage → sealPassportV2 → verifyPassport.
 *
 * This is the test that makes the nesting mean something. It checks that the Cedar bundle the
 * compiler actually produced is the one the manifest and the register entry were sealed over —
 * if the digests came from a separately lowered bundle, the binding would prove nothing about
 * what was compiled.
 */

/** Every mechanism this deployment could attest to, so the coverage exercises all five keys. */
const ALL_ATTESTED: Attestations = {
  toolManifest: ATTESTED,
  auditIntegrity: ATTESTED,
  controlPlaneIntegrity: ATTESTED,
  identityIntegrity: ATTESTED,
  resourceResilience: ATTESTED,
};

let passport: PassportV2;
let ir: ReturnType<typeof liftOrThrow>;
let cedarDigest: string;

beforeAll(async () => {
  const compiled = await createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  const bundle = { policies: compiled.policies, schema: compiled.schema };
  ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  const artifacts = artifactsOf(ir);

  // The compiler's own bundle and the one lowered from the IR must be the same object, or the
  // digest the manifest binds would belong to a compilation nobody ran.
  expect(canonicalJson(artifacts.layers.cedar)).toBe(canonicalJson(bundle));
  cedarDigest = cedarDigestOf(artifacts.layers.cedar);
  expect(cedarDigest).toBe(canonicalDigest(bundle));

  const report = await createSecurityGate().run(northStarTarget(bundle));
  const attacks = projectAttacks(report, { irId: contentId("ir", ir), cedar: bundle });
  if (!attacks.ok) {
    throw new Error(attacks.code);
  }
  const coverage = domainCoverage(ir, undefined, { attestations: ALL_ATTESTED });
  if (!coverage.ok) {
    throw new Error(coverage.code);
  }
  const sealed = sealPassportV2(
    {
      version: "passport-v2",
      requirement: NORTH_STAR_REQUIREMENT,
      ir,
      ...artifacts,
      attacks: attacks.attacks,
      coverage: coverage.report,
      attestations: ALL_ATTESTED,
      ...nestedOf(ir, cedarDigest),
    },
    { signer: TEST_SIGNER, verifier: TEST_VERIFIER, clock: FIXED_CLOCK },
  );
  if (!sealed.ok) {
    throw new Error(sealed.code);
  }
  passport = sealed.passport;
}, 180_000);

function codes(candidate: unknown): string[] {
  return verifyPassport(candidate, { verifier: TEST_VERIFIER }).failures.map(
    (failure) => `${failure.code}/${failure.detail}`,
  );
}

describe("a nested north-star passport, end to end", () => {
  it("verifies, and says what each of the 25 domains actually stands on", () => {
    // The real corpus really ran: 20 attacks, all defeated, none vacuous.
    expect(passport.attacks).toMatchObject({
      corpus: "default",
      passed: true,
      totalAttacks: 20,
      defeated: 20,
      vacuous: [],
    });
    expect(verifyPassport(passport, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    const status = (id: string) => passport.coverage.domains.find((entry) => entry.domainId === id);
    // The four built layers are proven; the five attested mechanisms read enforced and name the
    // evidence they rest on; everything else is honest about having none.
    expect(["01", "02", "03", "04"].map((id) => status(id)?.status)).toEqual([
      "proven",
      "proven",
      "proven",
      "proven",
    ]);
    expect(status("05")?.backedBy).toEqual(["signed_identity"]);
    expect(status("06")?.backedBy).toEqual(["signed_manifest"]);
    expect(status("15")?.backedBy).toEqual(["signed_resilience"]);
    expect(status("20")?.backedBy).toEqual(["signed_governance"]);
    expect(status("22")?.backedBy).toEqual(["signed_checkpoints"]);
    for (const id of ["05", "06", "15", "20", "22"]) {
      expect(status(id)?.status, id).toBe("enforced");
    }
    expect(passport.coverage.deployGate).toBe("clear");
  });

  it("binds the manifest to the bundle the compiler produced, not to a look-alike", () => {
    const built = buildToolManifest(ir, { bindings: [...NORTH_STAR_BINDINGS] });
    if (!built.ok) {
      throw new Error(built.code);
    }
    expect(passport.toolManifest?.spec.irId).toBe(contentId("ir", ir));
    expect(passport.toolManifest?.spec.cedarBundleDigest).toBe(cedarDigest);
    expect(canonicalJson(passport.toolManifest?.spec)).toBe(canonicalJson(built.spec));
    // The register entry binds the same two facts, in the register's own spelling of the address.
    expect(passport.policyVersion?.record.irHash).toBe(contentId("ir", ir).slice("ir-".length));
    expect(passport.policyVersion?.record.bundleDigest).toBe(cedarDigest);
  });

  it("catches a manifest swapped inside the file and re-signed with the operator's key", () => {
    const edited = resealForgedV2({
      ...passport,
      toolManifest: {
        ...passport.toolManifest,
        producedAt: "2020-01-01T00:00:00.000Z",
      } as PassportV2["toolManifest"],
    });
    // The outer signature is genuine — the forger had the key. The manifest's own signature is
    // what gives the edit away, and the attestation that leaned on it falls with it.
    expect(codes(edited).sort()).toEqual([
      "attestation_unbacked:toolManifest/toolManifest",
      "nested_bad_signature:toolManifest/bad_signature",
    ]);
  });

  it("survives the file round-trip a regulator performs", () => {
    const text = exportPassport(passport);
    const parsed = parsePassport(text);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(verifyPassport(parsed.value, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    // Written in the documented order, and re-exportable byte for byte.
    const keys = Object.keys(parsed.value as Record<string, unknown>);
    expect(keys).toEqual([...SECTION_ORDER_V2]);
    expect(exportPassport(parsed.value as PassportV2)).toBe(text);
  });
});
