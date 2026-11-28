import { createHash } from "node:crypto";

import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import {
  canonicalJson,
  cedarLowering,
  contentId,
  liftToIR,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { sealPolicyVersion } from "./policy-version-seal";
import { verifyPolicyVersion } from "./policy-version-verify";
import {
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  scriptedModel,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";

/**
 * The whole way from an operator's sentence to a signed register entry a regulator can check:
 * the real compiler produces the Cedar bundle, the real lift produces the IR, and the version is
 * sealed against both. What this proves is that the two digests in the signature are the ones the
 * open compiler actually derives — without that, the signature would attest to nothing.
 */

const AUTHOR = "author@bank.example";
const APPROVER = "approver@bank.example";
const APPROVED_AT = "2026-11-28T09:30:00.000Z";

async function compiledNorthStar(): Promise<{
  readonly ir: SecurityPolicyIR;
  readonly bundleDigest: string;
}> {
  const compiled = await createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  const lifted = liftToIR(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    throw new Error("lowering failed");
  }
  // The digest is over what the open compiler derives from the IR, and that text is the bundle
  // the deployment enforces: the equality is what makes the signature mean something.
  expect(canonicalJson(lowered.output)).toBe(
    canonicalJson({ policies: compiled.policies, schema: compiled.schema }),
  );
  return {
    ir: lifted.ir,
    bundleDigest: createHash("sha256").update(canonicalJson(lowered.output), "utf8").digest("hex"),
  };
}

describe("policy versions over a real compilation", () => {
  it("seals the compiled policy and verifies it back", async () => {
    const { ir, bundleDigest } = await compiledNorthStar();
    const sealed = sealPolicyVersion(
      {
        versionNumber: 1,
        requirementText: NORTH_STAR_REQUIREMENT,
        irHash: contentId("ir", ir).slice("ir-".length),
        bundleDigest,
        authorSub: AUTHOR,
        approverSub: APPROVER,
        approvedAt: APPROVED_AT,
      },
      { signer: TEST_SIGNER },
    );
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) {
      throw new Error(sealed.code);
    }
    expect(verifyPolicyVersion(sealed.signed, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    // The requirement is bound by its digest, so the regulator can confirm the text they hold.
    expect(sealed.signed.record.requirementHash).toBe(
      createHash("sha256").update(NORTH_STAR_REQUIREMENT, "utf8").digest("hex"),
    );
  });

  it("will not let one deployment's version pass as another's", async () => {
    const { ir, bundleDigest } = await compiledNorthStar();
    const irHash = contentId("ir", ir).slice("ir-".length);
    const base = {
      versionNumber: 1,
      requirementText: NORTH_STAR_REQUIREMENT,
      irHash,
      bundleDigest,
      authorSub: AUTHOR,
      approverSub: APPROVER,
      approvedAt: APPROVED_AT,
    };
    const sealed = sealPolicyVersion(base, { signer: TEST_SIGNER });
    if (!sealed.ok) {
      throw new Error(sealed.code);
    }
    // A different compilation of the same policy: the signature does not carry over.
    const elsewhere = sealPolicyVersion(
      { ...base, bundleDigest: "f".repeat(64) },
      { signer: TEST_SIGNER },
    );
    if (!elsewhere.ok) {
      throw new Error(elsewhere.code);
    }
    expect(elsewhere.signed.signature.value).not.toBe(sealed.signed.signature.value);
    const swapped = JSON.parse(JSON.stringify(sealed.signed)) as typeof sealed.signed;
    Reflect.set(swapped.record, "bundleDigest", "f".repeat(64));
    expect(verifyPolicyVersion(swapped, { verifier: TEST_VERIFIER }).valid).toBe(false);
  });

  it("refuses a self-approved version even when everything else is genuine", async () => {
    const { ir, bundleDigest } = await compiledNorthStar();
    expect(
      sealPolicyVersion(
        {
          versionNumber: 1,
          requirementText: NORTH_STAR_REQUIREMENT,
          irHash: contentId("ir", ir).slice("ir-".length),
          bundleDigest,
          authorSub: AUTHOR,
          approverSub: AUTHOR,
          approvedAt: APPROVED_AT,
        },
        { signer: TEST_SIGNER },
      ),
    ).toEqual({ ok: false, code: "self_approval" });
  });
});
