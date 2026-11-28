import { canonicalJson, type IRVocabulary } from "@mcpshield/security-ir";
import { afterEach, beforeAll, describe, expect, it } from "vitest";

import { cedarDigestOf } from "./attacks";
import { standsAttested } from "./nested";
import { sealPassportV2 } from "./seal-v2";
import {
  APPROVAL,
  artifactsOf,
  ATTESTED,
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  FOREIGN_VERIFIER,
  liftOrThrow,
  nestedOf,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  resealForgedV2,
  TEST_SIGNER,
  TEST_VERIFIER,
  v2InputOf,
} from "./test-support";
import type { Failure, NestedSection, PassportV2, Verifier } from "./types";
import { verifyPassport } from "./verify";

/**
 * Verifying a v2 passport: the nested half, which is where the step's claim lives. Every forgery
 * below is signed with the operator's own key — `resealForgedV2` recomputes the digests and the
 * root, so the outer signature is genuine. What has to catch the edit is the nested document's
 * own signature, the re-derivation, or the rule that an attestation needs its document.
 */

const DEPS = { verifier: TEST_VERIFIER };

let ir: ReturnType<typeof liftOrThrow>;
let cedarDigest: string;
let nested: ReturnType<typeof nestedOf>;
let otherNested: ReturnType<typeof nestedOf>;
let full: PassportV2;

beforeAll(() => {
  ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  cedarDigest = cedarDigestOf(artifactsOf(ir).layers.cedar);
  nested = nestedOf(ir, cedarDigest);

  const otherVocabulary: IRVocabulary = {
    ...NORTH_STAR_VOCABULARY,
    branches: [...(NORTH_STAR_VOCABULARY.branches ?? []), "oskemen"],
  };
  const otherIr = liftOrThrow(NORTH_STAR_PROPOSAL, otherVocabulary);
  otherNested = nestedOf(otherIr, cedarDigestOf(artifactsOf(otherIr).layers.cedar));

  full = sealOrThrow(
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
});

function sealOrThrow(input: unknown, signer = TEST_SIGNER): PassportV2 {
  const result = sealPassportV2(input, { signer, verifier: TEST_VERIFIER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.passport;
}

function codes(passport: unknown, deps: { readonly verifier: Verifier } = DEPS): string[] {
  return verifyPassport(passport, deps).failures.map((failure: Failure) => failure.code);
}

/** A copy without the named top-level section, as a producer writing the file would leave it out. */
function without(passport: unknown, section: string): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(passport as Record<string, unknown>).filter(([key]) => key !== section),
  );
}

/** A copy without the named nested section (and without its digest, which is recomputed). */
function withoutSection(passport: PassportV2, section: NestedSection): PassportV2 {
  return resealForgedV2(without(passport, section) as unknown as PassportV2);
}

describe("verifyPassport: a v2 passport that holds up", () => {
  it("verifies a sealed passport carrying all three documents", () => {
    expect(verifyPassport(full, DEPS)).toEqual({ valid: true, failures: [] });
  });

  it("verifies a passport with no attestations and no documents", () => {
    expect(verifyPassport(sealOrThrow(v2InputOf(ir)), DEPS)).toEqual({ valid: true, failures: [] });
  });

  it("verifies the two attestations that have no signed document, without one", () => {
    const passport = sealOrThrow(
      v2InputOf(ir, {
        attestations: { identityIntegrity: ATTESTED, resourceResilience: ATTESTED },
      }),
    );
    expect(verifyPassport(passport, DEPS)).toEqual({ valid: true, failures: [] });
  });

  it("is deterministic over ten runs and does not mutate the document", () => {
    const before = canonicalJson(full);
    const first = canonicalJson(verifyPassport(full, DEPS));
    for (let run = 0; run < 10; run += 1) {
      expect(canonicalJson(verifyPassport(full, DEPS))).toBe(first);
    }
    expect(canonicalJson(full)).toBe(before);
  });
});

describe("verifyPassport: the two versions never read under each other's rules", () => {
  it("refuses a v2 passport whose version says v1, and the reverse", () => {
    expect(codes({ ...full, version: "passport-v1" })).toEqual(["invalid_passport"]);
    // A v1-shaped document claiming to be v2 lacks the mandatory sections and is refused.
    const v1Shaped = without(
      without(without(v2InputOf(ir), "coverage"), "attestations"),
      "version",
    );
    expect(codes({ ...v1Shaped, version: "passport-v2" })).toEqual(["invalid_passport"]);
  });

  it("refuses a v2 passport that drops a mandatory section", () => {
    for (const section of ["coverage", "attestations"] as const) {
      expect(codes(without(full, section)), section).toEqual(["invalid_passport"]);
    }
  });
});

describe("verifyPassport: the coverage must be derived, not recorded", () => {
  it("refuses a coverage the open compiler does not reproduce", () => {
    const forged = resealForgedV2({
      ...full,
      coverage: { ...full.coverage, deployGate: "blocked" },
    });
    expect(codes(forged)).toEqual(["coverage_mismatch"]);
  });

  it("refuses a coverage that calls domain 05 proven", () => {
    // The forgery the passport exists to refuse: `proven` is the prover's word about the four
    // built layers, and no signature, test or declaration may read as it.
    const domains = full.coverage.domains.map((entry) =>
      entry.domainId === "05" ? { ...entry, status: "proven" as const } : entry,
    );
    const forged = resealForgedV2({ ...full, coverage: { ...full.coverage, domains } });
    expect(codes(forged).sort()).toEqual(["coverage_dishonest:05", "coverage_mismatch"]);
  });

  it("refuses every domain outside the four built layers being called proven", () => {
    for (const domainId of ["05", "06", "15", "20", "22", "25"]) {
      const domains = full.coverage.domains.map((entry) =>
        entry.domainId === domainId ? { ...entry, status: "proven" as const } : entry,
      );
      const forged = resealForgedV2({ ...full, coverage: { ...full.coverage, domains } });
      expect(codes(forged), domainId).toContain(`coverage_dishonest:${domainId}`);
    }
  });

  it("accepts the four built layers reading proven, which is where the word belongs", () => {
    // The north star proves 01-04 on its own; the passport must not object to its own evidence.
    const proven = full.coverage.domains.filter((entry) => entry.status === "proven");
    expect(proven.map((entry) => entry.domainId)).toEqual(["01", "02", "03", "04"]);
    expect(verifyPassport(full, DEPS).valid).toBe(true);
  });
});

describe("verifyPassport: an attestation needs its document", () => {
  it("refuses each backed attestation whose document was removed", () => {
    for (const [key, section] of [
      ["toolManifest", "toolManifest"],
      ["auditIntegrity", "checkpoint"],
      ["controlPlaneIntegrity", "policyVersion"],
    ] as const) {
      const forged = withoutSection(full, section);
      // The coverage still records the attestation, so it still reproduces: the only thing wrong
      // with this document is that the attestation has nothing behind it.
      expect(codes(forged), key).toEqual([`attestation_unbacked:${key}`]);
    }
  });

  it("refuses an attestation added to a passport that never carried the document", () => {
    const bare = sealOrThrow(v2InputOf(ir));
    const attestations = { toolManifest: ATTESTED };
    const forged = resealForgedV2({ ...bare, attestations });
    expect(codes(forged).sort()).toEqual([
      "attestation_unbacked:toolManifest",
      "coverage_mismatch",
    ]);
  });

  it("refuses an attestation whose document is present but does not verify", () => {
    const forged = resealForgedV2({
      ...full,
      checkpoint: {
        ...full.checkpoint,
        checkpoint: { ...full.checkpoint?.checkpoint, sequenceNumber: 9_999 },
      } as PassportV2["checkpoint"],
    });
    // Two independent facts: the document is not signed for that head, and the attestation that
    // leaned on it is therefore unbacked.
    expect(codes(forged).sort()).toEqual([
      "attestation_unbacked:auditIntegrity",
      "nested_bad_signature:checkpoint",
    ]);
  });

  it("never demands a document for the two attestations that have none", () => {
    for (const key of ["identityIntegrity", "resourceResilience"] as const) {
      const passport = sealOrThrow(v2InputOf(ir, { attestations: { [key]: ATTESTED } }));
      expect(codes(passport), key).toEqual([]);
    }
  });

  it("demands nothing for an attestation whose halves are not both true", () => {
    const passport = sealOrThrow(
      v2InputOf(ir, { attestations: { toolManifest: { bound: true, verified: false } } }),
    );
    expect(codes(passport)).toEqual([]);
  });

  it("reads attestations as own data properties, so a getter earns nothing", () => {
    // Two defences in line: the snapshot refuses a getter before any rule sees it, and the rule
    // itself compares own data properties against a literal `true`. Either alone would do; the
    // one that answers here is the snapshot, which is why the code is `invalid_passport`.
    const bare = sealOrThrow(v2InputOf(ir));
    const hostile = {
      ...bare,
      attestations: {
        get toolManifest() {
          return ATTESTED;
        },
      },
    };
    expect(codes(hostile)).toEqual(["invalid_passport"]);
    expect(standsAttested(hostile.attestations, "toolManifest")).toBe(false);
    // And an inherited flag is no attestation either.
    expect(standsAttested(Object.create({ toolManifest: ATTESTED }), "toolManifest")).toBe(false);
    expect(standsAttested({ toolManifest: { bound: 1, verified: "yes" } }, "toolManifest")).toBe(
      false,
    );
  });
});

describe("verifyPassport: each nested document answers for itself", () => {
  it("catches an edit to every nested document, under a genuine outer signature", () => {
    const edits: readonly [NestedSection, PassportV2][] = [
      [
        "toolManifest",
        {
          ...full,
          toolManifest: {
            ...full.toolManifest,
            producedAt: "2020-01-01T00:00:00.000Z",
          } as PassportV2["toolManifest"],
        },
      ],
      [
        "checkpoint",
        {
          ...full,
          checkpoint: {
            ...full.checkpoint,
            checkpoint: { ...full.checkpoint?.checkpoint, hash: "aa".repeat(32) },
          } as PassportV2["checkpoint"],
        },
      ],
      [
        "policyVersion",
        {
          ...full,
          policyVersion: {
            ...full.policyVersion,
            record: { ...full.policyVersion?.record, versionNumber: 99 },
          } as PassportV2["policyVersion"],
        },
      ],
    ];
    for (const [section, edited] of edits) {
      expect(codes(resealForgedV2(edited)), section).toContain(`nested_bad_signature:${section}`);
    }
  });

  it("catches a document signed by another key", () => {
    const foreign = nestedOf(ir, cedarDigest, FOREIGN_SIGNER);
    const forged = resealForgedV2({ ...full, toolManifest: foreign.toolManifest });
    expect(codes(forged)).toContain("nested_bad_signature:toolManifest");
  });

  it("catches a manifest and a register entry that name another policy", () => {
    const manifest = resealForgedV2({ ...full, toolManifest: otherNested.toolManifest });
    expect(codes(manifest)).toEqual(["nested_ir_mismatch:toolManifest"]);
    const version = resealForgedV2({ ...full, policyVersion: otherNested.policyVersion });
    expect(codes(version)).toEqual(["nested_ir_mismatch:policyVersion"]);
  });

  it("has no mismatch code for the checkpoint, which names no policy", () => {
    // A checkpoint anchors an audit chain, not a policy, and carries no IR address: a code for a
    // mismatch it cannot have would describe the contract falsely.
    const serialised = JSON.stringify(full.checkpoint);
    expect(serialised).not.toContain(full.irId);
    expect(serialised).not.toContain("irHash");
  });
});

describe("verifyPassport: the structural rules of a v2 file", () => {
  it("refuses digests that do not describe the sections present", () => {
    // A digest for a section the file does not carry. Hand-editing a passport this way is how an
    // attestation loses its document, so the report must name both faults, not only the first.
    const noSection = {
      ...without(full, "toolManifest"),
      digests: { ...full.digests, toolManifest: "0".repeat(64) },
    };
    const report = verifyPassport(noSection, DEPS);
    expect(report.valid).toBe(false);
    expect(report.failures).toContainEqual({ code: "invalid_passport", detail: "digest_presence" });
    expect(report.failures.map((failure) => failure.code)).toContain(
      "attestation_unbacked:toolManifest",
    );

    // And a section the digests leave unsigned.
    const missing = { ...full, digests: without(full.digests, "checkpoint") };
    expect(verifyPassport(missing, DEPS).failures).toContainEqual({
      code: "invalid_passport",
      detail: "digest_presence",
    });
  });

  it("refuses a recorded digest that is not the section's, with the signature still genuine", () => {
    // The signature covers the recomputed digests, so changing only a recorded one leaves the
    // root valid and isolates the finding.
    const forged = { ...full, digests: { ...full.digests, coverage: "1".repeat(64) } };
    expect(codes(forged)).toEqual(["digest_mismatch"]);
  });

  it("refuses an unsigned passport and one signed by another key", () => {
    expect(codes(without(full, "signature"))).toEqual(["unsigned"]);
    expect(codes(full, { verifier: FOREIGN_VERIFIER })).toContain("bad_signature");
  });

  it("refuses a passport whose IR was replaced, address and all", () => {
    const otherIr = liftOrThrow(NORTH_STAR_PROPOSAL, {
      ...NORTH_STAR_VOCABULARY,
      branches: [...(NORTH_STAR_VOCABULARY.branches ?? []), "taraz"],
    });
    const forged = resealForgedV2({ ...full, ir: otherIr });
    expect(codes(forged)).toContain("ir_address_mismatch");
  });
});

describe("verifyPassport: a verifier that misbehaves", () => {
  const seen: unknown[] = [];
  const onUnhandled = (reason: unknown): void => {
    seen.push(reason);
  };

  afterEach(() => {
    process.off("unhandledRejection", onUnhandled);
    seen.length = 0;
  });

  it("survives a verifier that answers with a rejected promise, at every call site", async () => {
    process.on("unhandledRejection", onUnhandled);
    // A verifier backed by a key service may answer asynchronously. A promise is truthy but is
    // not a literal `true`, so it is refused — and it must also be drained, because a rejection
    // nobody observes ends the process and takes every honest request with it.
    const rejecting: Verifier = {
      algorithm: "ed25519",
      keyId: TEST_VERIFIER.keyId,
      verify: () => Promise.reject(new Error("key service down")) as never,
    };
    const report = verifyPassport(full, { verifier: rejecting });
    expect(report.valid).toBe(false);
    expect(report.failures.map((failure) => failure.code)).toContain("bad_signature");

    // A control rejection in the same tick proves the listener works, so the absence of the
    // verifier's rejections below is the drain and not a dead assertion.
    const control = new Error("control");
    void Promise.reject(control);
    await new Promise((resolve) => setImmediate(resolve));
    expect(seen).toEqual([control]);
  });

  it("refuses every answer that is not a literal true", () => {
    for (const answer of [
      1,
      "true",
      {},
      [],
      null,
      undefined,
      Number.NaN,
      "yes",
      new Boolean(true),
    ]) {
      const sloppy: Verifier = {
        algorithm: "ed25519",
        keyId: TEST_VERIFIER.keyId,
        verify: () => answer as never,
      };
      expect(codes(full, { verifier: sloppy }), JSON.stringify(answer ?? null)).toContain(
        "bad_signature",
      );
    }
  });

  it("turns a throwing verifier into a refusal, not an exception", () => {
    const throwing: Verifier = {
      algorithm: "ed25519",
      keyId: TEST_VERIFIER.keyId,
      verify: () => {
        throw new Error("hsm offline");
      },
    };
    expect(verifyPassport(full, { verifier: throwing }).valid).toBe(false);
  });
});

describe("verifyPassport: literal-free findings", () => {
  it("names no word of the policy, the documents, the approvers or the keys", () => {
    const forgeries = [
      resealForgedV2({ ...full, toolManifest: otherNested.toolManifest }),
      withoutSection(full, "policyVersion"),
      resealForgedV2({ ...full, coverage: { ...full.coverage, deployGate: "blocked" } }),
      { ...full, digests: { ...full.digests, ir: "2".repeat(64) } },
    ];
    const serialised = JSON.stringify(forgeries.map((forged) => verifyPassport(forged, DEPS)));
    for (const literal of [
      "credit-dossier-read",
      "core-banking-adapter",
      "banking_secrecy",
      "almaty",
      NORTH_STAR_REQUIREMENT,
      APPROVAL.approverSub,
      APPROVAL.authorSub,
      TEST_SIGNER.keyId,
      cedarDigest,
      full.irId,
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});
