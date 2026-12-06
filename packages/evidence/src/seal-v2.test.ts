import {
  canonicalJson,
  contentId,
  domainCoverage,
  type IRVocabulary,
} from "@mcpshield/security-ir";
import { beforeAll, describe, expect, it } from "vitest";

import { cedarDigestOf } from "./attacks";
import { coverageSchema } from "./nested";
import { PASSPORT_V2_SECTIONS, ROOT_DOMAIN_V2, sealPassportV2, sectionDigestsV2 } from "./seal-v2";
import { ROOT_DOMAIN } from "./seal";
import {
  APPROVAL,
  artifactsOf,
  ATTESTED,
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  liftOrThrow,
  nestedOf,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  TEST_SIGNER,
  TEST_VERIFIER,
  v2InputOf,
} from "./test-support";
import type { PassportV2, SealResultV2 } from "./types";

/**
 * Sealing a v2 passport. The rule it is held to is v1's: the producer never signs a document a
 * verifier would reject, so every refusal here has a matching failure in `verify-v2.test.ts`.
 */

const DEPS = { signer: TEST_SIGNER, verifier: TEST_VERIFIER, clock: FIXED_CLOCK };

let ir: ReturnType<typeof liftOrThrow>;
let cedarDigest: string;
let nested: ReturnType<typeof nestedOf>;

/** A second policy, differing only in a declared branch, so its content address differs. */
let otherIr: ReturnType<typeof liftOrThrow>;
let otherNested: ReturnType<typeof nestedOf>;

beforeAll(() => {
  ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  cedarDigest = cedarDigestOf(artifactsOf(ir).layers.cedar);
  nested = nestedOf(ir, cedarDigest);

  const otherVocabulary: IRVocabulary = {
    ...NORTH_STAR_VOCABULARY,
    branches: [...(NORTH_STAR_VOCABULARY.branches ?? []), "oskemen"],
  };
  otherIr = liftOrThrow(NORTH_STAR_PROPOSAL, otherVocabulary);
  otherNested = nestedOf(otherIr, cedarDigestOf(artifactsOf(otherIr).layers.cedar));
});

function seal(input: unknown): SealResultV2 {
  return sealPassportV2(input, DEPS);
}

function sealedOrThrow(input: unknown): PassportV2 {
  const result = seal(input);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.passport;
}

describe("sealPassportV2: the document it will sign", () => {
  it("seals the north star with no attestations and no nested documents", () => {
    const passport = sealedOrThrow(v2InputOf(ir));
    expect(passport.version).toBe("passport-v2");
    expect(passport.irId).toBe(contentId("ir", ir));
    expect(passport.attestations).toEqual({});
    expect(passport.toolManifest).toBeUndefined();
    expect(passport.checkpoint).toBeUndefined();
    expect(passport.policyVersion).toBeUndefined();
    // Exactly the seven sections a v2 passport always carries, and no nested digest.
    expect(Object.keys(passport.digests).sort()).toEqual([...PASSPORT_V2_SECTIONS].sort());
    expect(passport.signature?.keyId).toBe(TEST_SIGNER.keyId);
  });

  it("carries the three signed documents and a digest for each", () => {
    const passport = sealedOrThrow(
      v2InputOf(ir, {
        attestations: {
          toolManifest: ATTESTED,
          auditIntegrity: ATTESTED,
          controlPlaneIntegrity: ATTESTED,
          identityIntegrity: ATTESTED,
          resourceResilience: ATTESTED,
        },
        sections: nested,
      }),
    );
    expect(Object.keys(passport.digests).sort()).toEqual(
      [...PASSPORT_V2_SECTIONS, "toolManifest", "checkpoint", "policyVersion"].sort(),
    );
    expect(passport.digests.toolManifest).toMatch(/^[0-9a-f]{64}$/);
    expect(passport.toolManifest).toEqual(nested.toolManifest);
    // Domain 20 reads enforced only because the signed register is in the file.
    const domain = passport.coverage.domains.find((entry) => entry.domainId === "20");
    expect(domain?.status).toBe("enforced");
    expect(domain?.backedBy).toEqual(["signed_governance"]);
  });

  it("is deterministic: the same input and clock give the same bytes, ten times over", () => {
    const input = v2InputOf(ir, {
      attestations: { toolManifest: ATTESTED },
      sections: { toolManifest: nested.toolManifest },
    });
    const first = canonicalJson(sealedOrThrow(input));
    for (let run = 0; run < 10; run += 1) {
      expect(canonicalJson(sealedOrThrow(input))).toBe(first);
    }
  });

  it("signs a root under its own domain, not the v1 one", () => {
    // Prefix-freedom is proved separately; what matters here is that the bytes differ, so a v1
    // signature can never be presented as a v2 signature over the same fields.
    const v2 = sealedOrThrow(v2InputOf(ir));
    const root = `${ROOT_DOMAIN_V2}${canonicalJson({
      version: "passport-v2",
      producedAt: v2.producedAt,
      irId: v2.irId,
      digests: v2.digests,
    })}`;
    expect(root.startsWith(ROOT_DOMAIN_V2)).toBe(true);
    expect(root.startsWith(ROOT_DOMAIN)).toBe(false);
  });

  it("parses the real coverage report with the schema the passport uses", () => {
    // The schema is strict where the honest-status guard reads; this is what catches drift in
    // security-ir's report instead of letting a malformed coverage through on a loose schema.
    const derived = domainCoverage(ir, undefined, { attestations: { toolManifest: ATTESTED } });
    if (!derived.ok) {
      throw new Error(derived.code);
    }
    expect(coverageSchema.safeParse(derived.report).success).toBe(true);
  });
});

describe("sealPassportV2: what it refuses to sign", () => {
  it("refuses a coverage that is not the one the open compiler derives", () => {
    const input = v2InputOf(ir);
    const coverage = input["coverage"] as { readonly deployGate: string };
    expect(seal({ ...input, coverage: { ...coverage, deployGate: "blocked" } })).toEqual({
      ok: false,
      code: "coverage_mismatch",
    });
  });

  it("refuses a coverage computed for attestations the passport does not record", () => {
    // The producer attested a manifest to itself, then recorded an empty attestation set: the
    // coverage would claim domain 06 while the document says nothing was attested.
    const attested = v2InputOf(ir, {
      attestations: { toolManifest: ATTESTED },
      sections: { toolManifest: nested.toolManifest },
    });
    expect(seal({ ...attested, attestations: {} })).toEqual({
      ok: false,
      code: "coverage_mismatch",
    });
  });

  it("refuses a coverage that calls a domain proven which nothing can prove", () => {
    const input = v2InputOf(ir);
    const coverage = input["coverage"] as {
      readonly domains: readonly { readonly domainId: string }[];
    };
    const domains = coverage.domains.map((entry) =>
      entry.domainId === "05" ? { ...entry, status: "proven" } : entry,
    );
    expect(seal({ ...input, coverage: { ...coverage, domains } })).toEqual({
      ok: false,
      code: "coverage_dishonest:05",
    });
  });

  it("refuses a nested document that does not verify under its own key", () => {
    for (const [section, artefact] of [
      ["toolManifest", nestedOf(ir, cedarDigest, FOREIGN_SIGNER).toolManifest],
      ["checkpoint", nestedOf(ir, cedarDigest, FOREIGN_SIGNER).checkpoint],
      ["policyVersion", nestedOf(ir, cedarDigest, FOREIGN_SIGNER).policyVersion],
    ] as const) {
      expect(seal(v2InputOf(ir, { sections: { [section]: artefact } })), section).toEqual({
        ok: false,
        code: `nested_unverified:${section}`,
      });
    }
  });

  it("refuses a manifest and a register entry that name another policy", () => {
    expect(seal(v2InputOf(ir, { sections: { toolManifest: otherNested.toolManifest } }))).toEqual({
      ok: false,
      code: "nested_ir_mismatch:toolManifest",
    });
    expect(seal(v2InputOf(ir, { sections: { policyVersion: otherNested.policyVersion } }))).toEqual(
      { ok: false, code: "nested_ir_mismatch:policyVersion" },
    );
  });

  it("refuses an attestation that a signed document could settle but does not", () => {
    for (const key of ["toolManifest", "auditIntegrity", "controlPlaneIntegrity"] as const) {
      expect(seal(v2InputOf(ir, { attestations: { [key]: ATTESTED } })), key).toEqual({
        ok: false,
        code: `attestation_unbacked:${key}`,
      });
    }
  });

  it("seals the two attestations that have no document, with no document", () => {
    // Identity lives on the request path and resilience in configured bounds: neither leaves a
    // signed artefact, so requiring one would make an honest passport unsealable.
    const passport = sealedOrThrow(
      v2InputOf(ir, {
        attestations: { identityIntegrity: ATTESTED, resourceResilience: ATTESTED },
      }),
    );
    const status = (id: string) =>
      passport.coverage.domains.find((entry) => entry.domainId === id)?.status;
    expect(status("05")).toBe("enforced");
    expect(status("15")).toBe("enforced");
    expect(status("06")).toBe("not_enforced");
  });

  it("refuses an attestation whose halves are not literally true", () => {
    for (const half of [
      { bound: true, verified: false },
      { bound: false, verified: true },
      { bound: false, verified: false },
    ]) {
      // Not attested, so no document is demanded — and the coverage must say so too.
      const input = v2InputOf(ir, { attestations: { toolManifest: half } });
      const passport = sealedOrThrow(input);
      expect(
        passport.coverage.domains.find((entry) => entry.domainId === "06")?.status,
        JSON.stringify(half),
      ).toBe("not_enforced");
    }
  });

  it("refuses anything that is not a v2 input, with a code and never an exception", () => {
    const valid = v2InputOf(ir);
    const cases: readonly [string, unknown][] = [
      ["not an object", "passport"],
      ["null", null],
      ["no version", { ...valid, version: undefined }],
      ["the v1 version", { ...valid, version: "passport-v1" }],
      ["an unknown section", { ...valid, extra: 1 }],
      ["no coverage", { ...valid, coverage: undefined }],
      ["no attestations", { ...valid, attestations: undefined }],
      ["an unknown attestation key", { ...valid, attestations: { somethingElse: ATTESTED } }],
      ["a malformed nested document", { ...valid, checkpoint: { nope: true } }],
      [
        "a getter",
        {
          ...valid,
          get coverage() {
            return valid["coverage"];
          },
        },
      ],
    ];
    for (const [label, input] of cases) {
      expect(seal(input), label).toEqual({ ok: false, code: "invalid_input" });
    }
  });

  it("refuses a broken clock and a signer that will not sign", () => {
    const input = v2InputOf(ir);
    for (const now of [() => new Date(Number.NaN), () => "now", () => new Date(8.65e15)]) {
      expect(sealPassportV2(input, { ...DEPS, clock: { now } as never })).toEqual({
        ok: false,
        code: "invalid_clock",
      });
    }
    expect(
      sealPassportV2(input, {
        ...DEPS,
        signer: {
          algorithm: "ed25519",
          keyId: TEST_SIGNER.keyId,
          sign: () => {
            throw new Error("hsm offline");
          },
        },
      }),
    ).toEqual({ ok: false, code: "signing_failed" });
  });

  it("names no literal of the policy, the documents or the keys in any refusal", () => {
    const refusals = [
      seal("nonsense"),
      seal(v2InputOf(ir, { sections: { toolManifest: otherNested.toolManifest } })),
      seal(v2InputOf(ir, { attestations: { auditIntegrity: ATTESTED } })),
    ];
    const serialised = JSON.stringify(refusals);
    for (const literal of [
      "credit-dossier-read",
      "core-banking-adapter",
      "banking_secrecy",
      NORTH_STAR_REQUIREMENT,
      APPROVAL.approverSub,
      TEST_SIGNER.keyId,
      cedarDigest,
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("sectionDigestsV2", () => {
  it("gives a digest to a nested section exactly when it is present", () => {
    const base = {
      requirement: "r",
      ir: {},
      layers: {},
      consistency: {},
      attacks: {},
      coverage: {},
      attestations: {},
    };
    expect(Object.keys(sectionDigestsV2(base)).sort()).toEqual([...PASSPORT_V2_SECTIONS].sort());
    const withOne = sectionDigestsV2({ ...base, checkpoint: nested.checkpoint });
    expect(withOne.checkpoint).toMatch(/^[0-9a-f]{64}$/);
    expect(withOne.toolManifest).toBeUndefined();
    // An explicitly undefined section is an absent one, not a digest of `undefined`.
    expect(sectionDigestsV2({ ...base, checkpoint: undefined }).checkpoint).toBeUndefined();
  });
});
