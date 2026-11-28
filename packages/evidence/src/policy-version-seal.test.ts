import { createHash } from "node:crypto";

import { CHECKPOINT_DOMAIN } from "@mcpshield/audit";
import {
  canonicalJson,
  POLICY_VERSION_DOMAIN,
  POLICY_VERSION_VERSION,
  policyVersionRootMessage,
  TOOL_MANIFEST_DOMAIN,
} from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { sealPolicyVersion, type PolicyVersionInput } from "./policy-version-seal";
import { ROOT_DOMAIN } from "./seal";
import { ROOT_DOMAIN_V2 } from "./seal-v2";
import { FOREIGN_SIGNER, TEST_SIGNER } from "./test-support";

const AUTHOR = "author@bank.example";
const APPROVER = "approver@bank.example";
const REQUIREMENT =
  "Credit officers may read the credit dossier of clients of their own branch during working hours.";

function input(overrides: Partial<PolicyVersionInput> = {}): PolicyVersionInput {
  return {
    versionNumber: 7,
    requirementText: REQUIREMENT,
    irHash: "a".repeat(32),
    bundleDigest: "b".repeat(64),
    authorSub: AUTHOR,
    approverSub: APPROVER,
    approvedAt: "2026-11-28T09:30:00.000Z",
    ...overrides,
  };
}

describe("sealPolicyVersion", () => {
  it("binds the text by its digest, both operators and the compilation", () => {
    const sealed = sealPolicyVersion(input(), { signer: TEST_SIGNER });
    expect(sealed.ok).toBe(true);
    if (!sealed.ok) {
      throw new Error(sealed.code);
    }
    expect(sealed.signed.record).toEqual({
      version: POLICY_VERSION_VERSION,
      versionNumber: 7,
      requirementHash: createHash("sha256").update(REQUIREMENT, "utf8").digest("hex"),
      irHash: "a".repeat(32),
      bundleDigest: "b".repeat(64),
      authorSub: AUTHOR,
      approverSub: APPROVER,
      approvedAt: "2026-11-28T09:30:00.000Z",
    });
    // The record is bound by its digest, and the digest is what the signature covers.
    expect(sealed.signed.recordDigest).toBe(
      createHash("sha256").update(canonicalJson(sealed.signed.record), "utf8").digest("hex"),
    );
    expect(sealed.signed.signature.keyId).toBe(TEST_SIGNER.keyId);
    expect(Buffer.from(sealed.signed.signature.value, "base64")).toHaveLength(64);
    // The operator's own words are never in the artefact, only their digest.
    expect(JSON.stringify(sealed.signed)).not.toContain("Credit officers");
    expect(Object.isFrozen(sealed.signed)).toBe(true);
  });

  it("is deterministic: ten seals of one input are byte for byte the same", () => {
    const seals = Array.from({ length: 10 }, () =>
      sealPolicyVersion(input(), { signer: TEST_SIGNER }),
    ).map((result) => (result.ok ? canonicalJson(result.signed) : result.code));
    expect(new Set(seals).size).toBe(1);
  });

  it("refuses to sign a version its own author approved", () => {
    expect(sealPolicyVersion(input({ approverSub: AUTHOR }), { signer: TEST_SIGNER })).toEqual({
      ok: false,
      code: "self_approval",
    });
    // Different people, even with the same local part on different domains, are fine.
    expect(
      sealPolicyVersion(input({ approverSub: "author@other.example" }), { signer: TEST_SIGNER }).ok,
    ).toBe(true);
  });

  it.each([
    ["a version number of zero", { versionNumber: 0 }],
    ["a fractional version number", { versionNumber: 1.5 }],
    ["an empty requirement", { requirementText: "" }],
    ["a requirement over the limit", { requirementText: "x".repeat(2_001) }],
    ["a short ir hash", { irHash: "a".repeat(31) }],
    ["a non-hex ir hash", { irHash: "z".repeat(32) }],
    ["a short bundle digest", { bundleDigest: "b".repeat(63) }],
    ["an empty author", { authorSub: "" }],
    ["an instant without milliseconds", { approvedAt: "2026-11-28T09:30:00Z" }],
    ["an impossible instant", { approvedAt: "2026-02-31T09:30:00.000Z" }],
    // One identity, one spelling, in the signed material too: otherwise `a@bank.example` and
    // `A@bank.example` would be two people as far as the signature is concerned, and one human
    // could approve their own change while the artefact says two did.
    ["an uppercase author", { authorSub: "Author@bank.example" }],
    ["an uppercase approver", { approverSub: "Approver@bank.example" }],
    ["a decomposed author", { authorSub: "cafe\u0301@bank.example" }],
    ["a bidi override in the approver", { approverSub: "approver\u202e@bank.example" }],
    ["an author that is not an address", { authorSub: "author" }],
  ])("refuses %s", (_label, overrides) => {
    expect(
      sealPolicyVersion(input(overrides as Partial<PolicyVersionInput>), { signer: TEST_SIGNER }),
    ).toEqual({ ok: false, code: "invalid_input" });
  });

  it("refuses input that is not plain data, and never throws", () => {
    // A proxy that only traps `get` is transparent to a descriptor-based snapshot, which reads
    // values without invoking a getter: the result is the same as for the plain object, which is
    // the documented behaviour of this snapshot and not a way past it.
    const transparent = new Proxy(input(), {
      get: () => {
        throw new Error("trap");
      },
    });
    const sealed = sealPolicyVersion(transparent, { signer: TEST_SIGNER });
    const plain = sealPolicyVersion(input(), { signer: TEST_SIGNER });
    expect(
      sealed.ok && plain.ok && canonicalJson(sealed.signed) === canonicalJson(plain.signed),
    ).toBe(true);
    // A getter that throws is refused, because reading it is unavoidable.
    const hostile = {
      ...input(),
      get versionNumber(): number {
        throw new Error("trap");
      },
    };
    expect(sealPolicyVersion(hostile, { signer: TEST_SIGNER }).ok).toBe(false);
    const malformed: readonly unknown[] = [
      undefined,
      null,
      42,
      "version",
      [],
      { versionNumber: 1 },
    ];
    for (const [index, bad] of malformed.entries()) {
      expect(sealPolicyVersion(bad, { signer: TEST_SIGNER }).ok, String(index)).toBe(false);
    }
  });

  it("reports a signer that fails, a bad key id and a short signature as signing failures", () => {
    const cases = [
      {
        ...TEST_SIGNER,
        sign: (): Uint8Array => {
          throw new Error("hsm down");
        },
      },
      { ...TEST_SIGNER, keyId: "not-a-key-id" },
      { ...TEST_SIGNER, sign: (): Uint8Array => new Uint8Array(63) },
      {
        ...TEST_SIGNER,
        get keyId(): string {
          throw new Error("shifting getter");
        },
      },
    ];
    for (const [index, signer] of cases.entries()) {
      expect(sealPolicyVersion(input(), { signer }), String(index)).toEqual({
        ok: false,
        code: "signing_failed",
      });
    }
  });

  it("keeps the five signing domains pairwise prefix-free", () => {
    // One operator key signs all five artefacts, so no signature of one may be presentable as a
    // signature of another. `passport-v2` nests three of them under the fifth, which makes this
    // the property the whole nested document rests on.
    const domains = [
      ROOT_DOMAIN,
      ROOT_DOMAIN_V2,
      TOOL_MANIFEST_DOMAIN,
      CHECKPOINT_DOMAIN,
      POLICY_VERSION_DOMAIN,
    ];
    expect(new Set(domains).size).toBe(domains.length);
    for (const left of domains) {
      for (const right of domains) {
        if (left !== right) {
          expect(left.startsWith(right), `${left} vs ${right}`).toBe(false);
        }
      }
    }
    // And the root carries the domain, so a signature of one protocol is not one of another.
    const root = Buffer.from(
      policyVersionRootMessage({ versionNumber: 7, recordDigest: "c".repeat(64) }),
    ).toString("utf8");
    expect(root.startsWith(POLICY_VERSION_DOMAIN)).toBe(true);
    expect(root).toContain('"versionNumber":7');
  });

  it("signs with the key it was handed, and a foreign key gives a different signature", () => {
    const mine = sealPolicyVersion(input(), { signer: TEST_SIGNER });
    const theirs = sealPolicyVersion(input(), { signer: FOREIGN_SIGNER });
    if (!mine.ok || !theirs.ok) {
      throw new Error("sealing failed");
    }
    expect(mine.signed.signature.value).not.toBe(theirs.signed.signature.value);
    expect(mine.signed.recordDigest).toBe(theirs.signed.recordDigest);
  });
});
