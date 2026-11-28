import { createHash } from "node:crypto";

import { CHECKPOINT_DOMAIN } from "@mcpshield/audit";
import {
  canonicalJson,
  POLICY_VERSION_DOMAIN,
  policyVersionRootMessage,
  TOOL_MANIFEST_DOMAIN,
  type SignedPolicyVersion,
} from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { sealPolicyVersion, type PolicyVersionInput } from "./policy-version-seal";
import { POLICY_VERSION_FAILURES, verifyPolicyVersion } from "./policy-version-verify";
import { ROOT_DOMAIN } from "./seal";
import { FOREIGN_SIGNER, FOREIGN_VERIFIER, TEST_SIGNER, TEST_VERIFIER } from "./test-support";

const AUTHOR = "author@bank.example";
const APPROVER = "approver@bank.example";

function input(overrides: Partial<PolicyVersionInput> = {}): PolicyVersionInput {
  return {
    versionNumber: 7,
    requirementText: "Credit officers may read dossiers of their own branch in working hours.",
    irHash: "a".repeat(32),
    bundleDigest: "b".repeat(64),
    authorSub: AUTHOR,
    approverSub: APPROVER,
    approvedAt: "2026-11-28T09:30:00.000Z",
    ...overrides,
  };
}

function sealed(overrides: Partial<PolicyVersionInput> = {}): SignedPolicyVersion {
  const result = sealPolicyVersion(input(overrides), { signer: TEST_SIGNER });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.signed;
}

/** A structural copy, so a test can edit what the seal froze. */
function copyOf(signed: SignedPolicyVersion): SignedPolicyVersion {
  return JSON.parse(JSON.stringify(signed)) as SignedPolicyVersion;
}

describe("verifyPolicyVersion", () => {
  it("accepts what the operator's key sealed", () => {
    expect(verifyPolicyVersion(sealed(), { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
  });

  it.each([
    ["the version number", "versionNumber", 8],
    ["the requirement digest", "requirementHash", "c".repeat(64)],
    ["the ir address", "irHash", "d".repeat(32)],
    ["the bundle digest", "bundleDigest", "e".repeat(64)],
    ["the author", "authorSub", "someone@bank.example"],
    ["the approver", "approverSub", "else@bank.example"],
    ["the approval instant", "approvedAt", "2026-11-28T10:30:00.000Z"],
  ])("refuses an edit to %s", (_label, field, value) => {
    const tampered = copyOf(sealed());
    Reflect.set(tampered.record, field, value);
    const report = verifyPolicyVersion(tampered, { verifier: TEST_VERIFIER });
    expect(report.valid).toBe(false);
    // The digest is recomputed from the record, so the edit breaks the signature itself rather
    // than merely disagreeing with a stored field.
    expect(report.failures).toContain("digest_mismatch");
    expect(report.failures).toContain("bad_signature");
  });

  it("refuses a record whose digest was rewritten to match the edit", () => {
    const tampered = copyOf(sealed());
    Reflect.set(tampered.record, "versionNumber", 8);
    Reflect.set(
      tampered,
      "recordDigest",
      createHash("sha256").update(canonicalJson(tampered.record), "utf8").digest("hex"),
    );
    // The digest now agrees with the record, and the signature still does not.
    expect(verifyPolicyVersion(tampered, { verifier: TEST_VERIFIER })).toEqual({
      valid: false,
      failures: ["bad_signature"],
    });
  });

  it("refuses a foreign key, a mismatched key id and a flipped signature byte", () => {
    expect(verifyPolicyVersion(sealed(), { verifier: FOREIGN_VERIFIER })).toEqual({
      valid: false,
      failures: ["bad_signature"],
    });
    const other = sealPolicyVersion(input(), { signer: FOREIGN_SIGNER });
    if (!other.ok) {
      throw new Error(other.code);
    }
    expect(verifyPolicyVersion(other.signed, { verifier: TEST_VERIFIER })).toEqual({
      valid: false,
      failures: ["bad_signature"],
    });
    const flipped = copyOf(sealed());
    const bytes = Buffer.from(flipped.signature.value, "base64");
    bytes[0] = (bytes[0] ?? 0) ^ 0x01;
    Reflect.set(flipped.signature, "value", bytes.toString("base64"));
    expect(verifyPolicyVersion(flipped, { verifier: TEST_VERIFIER }).valid).toBe(false);
  });

  it("refuses a second spelling of the same signature", () => {
    const respelled = copyOf(sealed());
    // base64url instead of base64: the same bytes, a different artefact.
    const urlSafe = Buffer.from(respelled.signature.value, "base64").toString("base64url");
    Reflect.set(respelled.signature, "value", urlSafe);
    expect(verifyPolicyVersion(respelled, { verifier: TEST_VERIFIER }).valid).toBe(false);
  });

  it("accepts nothing but a literal true from the verifier, and survives a throwing one", () => {
    const signed = sealed();
    const answers: readonly unknown[] = [
      false,
      undefined,
      null,
      0,
      1,
      "true",
      {},
      [],
      Promise.resolve(true),
    ];
    for (const answer of answers) {
      const verifier = { ...TEST_VERIFIER, verify: (): never => answer as never };
      expect(verifyPolicyVersion(signed, { verifier }), String(answer)).toEqual({
        valid: false,
        failures: ["bad_signature"],
      });
    }
    // A throwing port must not lose the failures already found.
    const tampered = copyOf(signed);
    Reflect.set(tampered.record, "versionNumber", 8);
    const throwing = {
      ...TEST_VERIFIER,
      verify: (): boolean => {
        throw new Error("hsm down");
      },
    };
    const report = verifyPolicyVersion(tampered, { verifier: throwing });
    expect(report.valid).toBe(false);
    expect(report.failures).toEqual(["digest_mismatch", "bad_signature"]);
  });

  it("refuses a record that claims one person did both halves", () => {
    // Such a record cannot be sealed, so it is assembled by hand as an attacker would.
    const forged = copyOf(sealed());
    Reflect.set(forged.record, "approverSub", AUTHOR);
    const report = verifyPolicyVersion(forged, { verifier: TEST_VERIFIER });
    expect(report.valid).toBe(false);
    // The schema itself refuses it: four eyes is part of the signed material.
    expect(report.failures).toEqual(["invalid_version"]);
  });

  it.each([
    ["not an object", 42],
    ["null", null],
    ["missing the signature", { record: {}, recordDigest: "a".repeat(64) }],
    ["an unknown field", { ...{}, extra: 1 }],
    ["a short digest", { record: {}, recordDigest: "a", signature: {} }],
  ])("refuses an envelope that is %s", (_label, envelope) => {
    expect(verifyPolicyVersion(envelope, { verifier: TEST_VERIFIER })).toEqual({
      valid: false,
      failures: ["invalid_version"],
    });
  });

  it("refuses a signature made over another protocol's root", () => {
    const signed = sealed();
    const core = { recordDigest: signed.recordDigest, versionNumber: signed.record.versionNumber };
    const encoder = new TextEncoder();
    for (const domain of [ROOT_DOMAIN, TOOL_MANIFEST_DOMAIN, CHECKPOINT_DOMAIN, ""]) {
      const value = Buffer.from(
        TEST_SIGNER.sign(encoder.encode(domain + canonicalJson(core))),
      ).toString("base64");
      const crossed = copyOf(signed);
      Reflect.set(crossed.signature, "value", value);
      expect(verifyPolicyVersion(crossed, { verifier: TEST_VERIFIER }).valid, domain).toBe(
        domain === POLICY_VERSION_DOMAIN,
      );
    }
    // And the genuine root does verify, so the test is not vacuous.
    expect(
      TEST_VERIFIER.verify(
        policyVersionRootMessage(core),
        Buffer.from(signed.signature.value, "base64"),
      ),
    ).toBe(true);
  });

  it("never names a key, a digest or an operator in a failure", () => {
    const tampered = copyOf(sealed());
    Reflect.set(tampered.record, "authorSub", "secret-operator@bank.example");
    const report = verifyPolicyVersion(tampered, { verifier: TEST_VERIFIER });
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain("secret-operator");
    expect(serialized).not.toContain(TEST_VERIFIER.keyId);
    expect(serialized).not.toContain(tampered.recordDigest);
    expect(JSON.parse(serialized)).toEqual({
      valid: false,
      failures: ["digest_mismatch", "bad_signature"],
    });
  });
});

describe("findings of the step 20a review", () => {
  it("refuses a record whose two subjects are one human under two spellings", () => {
    // Four eyes is decided by comparing these strings, so the envelope must carry exactly one
    // spelling per identity: `Author@bank.example` approving `author@bank.example` is one person.
    for (const field of ["authorSub", "approverSub"] as const) {
      const forged = copyOf(sealed());
      Reflect.set(forged.record, field, "Author@bank.example");
      expect(verifyPolicyVersion(forged, { verifier: TEST_VERIFIER }), field).toEqual({
        valid: false,
        failures: ["invalid_version"],
      });
    }
  });

  it("survives a verifier that answers with a rejected promise, instead of exiting", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting = {
        ...TEST_VERIFIER,
        verify: (): never => Promise.reject(new Error("hsm down")) as never,
      };
      expect(verifyPolicyVersion(sealed(), { verifier: rejecting })).toEqual({
        valid: false,
        failures: ["bad_signature"],
      });
      // A control rejection proves the listener can see one at the moment of the assertion.
      const control = new Error("control: nobody observes this one");
      void Promise.reject(control);
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      expect(unhandled).toEqual([control]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("states only outcomes it can produce", () => {
    // `unsigned` and a "not canonical" code were in the list and unreachable: the schema
    // requires the signature and refuses an unknown field, and the record it yields is canonical
    // by construction. A code nothing can produce describes the contract falsely.
    expect([...POLICY_VERSION_FAILURES]).toEqual([
      "invalid_version",
      "bad_signature",
      "digest_mismatch",
      "verify_error",
    ]);
  });
});
