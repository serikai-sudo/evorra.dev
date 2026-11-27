import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  createIdentitySignerFromKeys,
  createIdentityVerifier,
  createIdentityVerifierFromKeys,
} from "./signer";
import { keySpellings, RFC8032_TEST1, RFC8032_TEST2, signerOf, verifierOf } from "./test-support";

const TEXT = new TextEncoder();

describe("Ed25519 keys and signatures", () => {
  it("reproduces the RFC 8032 TEST 1 signature byte for byte and verifies it", () => {
    const signature = signerOf(RFC8032_TEST1.privateKey).sign(new Uint8Array(0));
    expect(Buffer.from(signature).toString("hex")).toBe(RFC8032_TEST1.emptyMessageSignature);
    expect(verifierOf(RFC8032_TEST1.publicKey).verify(new Uint8Array(0), signature)).toBe(true);
    // Deterministic: the same message signs to the same bytes.
    const message = TEXT.encode("identity");
    expect(signerOf(RFC8032_TEST1.privateKey).sign(message)).toEqual(
      signerOf(RFC8032_TEST1.privateKey).sign(message),
    );
  });

  it("accepts the private key in every spelling, all yielding one key id", () => {
    const forms = keySpellings().private;
    const ids = new Set<string>();
    for (const [name, key] of Object.entries(forms)) {
      const result = createIdentitySignerFromKeys({ privateKey: key });
      expect(result.ok, name).toBe(true);
      if (!result.ok) {
        throw new Error(name);
      }
      ids.add(result.signer.keyId);
      expect(Buffer.from(result.signer.sign(new Uint8Array(0))).toString("hex"), name).toBe(
        RFC8032_TEST1.emptyMessageSignature,
      );
    }
    expect(ids.size).toBe(1);
  });

  it("accepts the public key in every spelling, matching the signer's key id", () => {
    const forms = keySpellings().public;
    const expected = signerOf(RFC8032_TEST1.privateKey).keyId;
    for (const [name, key] of Object.entries(forms)) {
      const result = createIdentityVerifierFromKeys({ publicKey: key });
      expect(result.ok, name).toBe(true);
      if (!result.ok) {
        throw new Error(name);
      }
      expect(result.verifier.keyId, name).toBe(expected);
      expect(result.verifier.algorithm, name).toBe("ed25519");
    }
  });

  it("rejects a signature made with another issuer's key, and the key ids differ", () => {
    const message = TEXT.encode("identity");
    const foreign = signerOf(RFC8032_TEST2.privateKey).sign(message);
    expect(verifierOf(RFC8032_TEST1.publicKey).verify(message, foreign)).toBe(false);
    expect(verifierOf(RFC8032_TEST2.publicKey).verify(message, foreign)).toBe(true);
    expect(signerOf(RFC8032_TEST1.privateKey).keyId).not.toBe(
      signerOf(RFC8032_TEST2.privateKey).keyId,
    );
  });

  it("rejects a flipped bit, a truncated signature, an altered message and zero bytes", () => {
    const message = TEXT.encode("identity");
    const verifier = verifierOf(RFC8032_TEST1.publicKey);
    const signature = signerOf(RFC8032_TEST1.privateKey).sign(message);
    const flipped = Uint8Array.from(signature);
    flipped[0] = (flipped[0] ?? 0) ^ 1;
    expect(verifier.verify(message, flipped)).toBe(false);
    expect(verifier.verify(message, signature.slice(0, 63))).toBe(false);
    expect(verifier.verify(TEXT.encode("identityy"), signature)).toBe(false);
    expect(verifier.verify(message, new Uint8Array(64))).toBe(false);
  });

  it("fails closed on a missing, empty, malformed or non-Ed25519 key", () => {
    expect(createIdentityVerifier({})).toEqual({ ok: false, code: "missing_public_key" });
    expect(createIdentityVerifier({ MCPSHIELD_IDENTITY_PUBLIC_KEY: "   " })).toEqual({
      ok: false,
      code: "missing_public_key",
    });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPublic = rsa.publicKey.export({ format: "pem", type: "spki" }).toString();
    const rsaPrivate = rsa.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    for (const bad of [
      "not a key",
      rsaPublic,
      Buffer.alloc(33).toString("base64"),
      RFC8032_TEST1.privateKey.slice(1),
      "x".repeat(9_000),
      // A private-key PEM would yield a public key; a verifier must be handed a public key.
      keySpellings().private.pem,
    ]) {
      expect(createIdentityVerifier({ MCPSHIELD_IDENTITY_PUBLIC_KEY: bad })).toEqual({
        ok: false,
        code: "invalid_public_key",
      });
    }
    for (const bad of [
      "not a key",
      "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
      Buffer.alloc(31).toString("base64"),
      "zz".repeat(32),
      rsaPrivate,
      keySpellings().public.pem,
    ]) {
      expect(createIdentitySignerFromKeys({ privateKey: bad })).toEqual({
        ok: false,
        code: "invalid_private_key",
      });
    }
  });

  it("freezes the ports and exposes nothing beyond the algorithm, key id and operation", () => {
    const signer = signerOf(RFC8032_TEST1.privateKey);
    const verifier = verifierOf(RFC8032_TEST1.publicKey);
    expect(Object.isFrozen(signer)).toBe(true);
    expect(Object.isFrozen(verifier)).toBe(true);
    expect(Object.keys(signer)).toEqual(["algorithm", "keyId", "sign"]);
    expect(Object.keys(verifier)).toEqual(["algorithm", "keyId", "verify"]);
    // An unrelated variable is ignored rather than refused.
    const forms = keySpellings().public;
    expect(
      createIdentityVerifier({
        MCPSHIELD_IDENTITY_PUBLIC_KEY: forms.pem,
        UNRELATED: "x",
      }).ok,
    ).toBe(true);
  });

  it("never echoes key material: results carry codes only", () => {
    const forms = keySpellings();
    const serialized = JSON.stringify([
      createIdentityVerifier({ MCPSHIELD_IDENTITY_PUBLIC_KEY: forms.public.pem }),
      createIdentityVerifier({ MCPSHIELD_IDENTITY_PUBLIC_KEY: `${forms.public.pem}garbage` }),
      createIdentitySignerFromKeys({ privateKey: forms.private.hex }),
      createIdentitySignerFromKeys({ privateKey: "broken" }),
    ]);
    for (const secret of [
      forms.private.hex,
      forms.private.rawBase64,
      forms.private.derBase64,
      forms.public.hex,
      "BEGIN PRIVATE KEY",
    ]) {
      expect(serialized).not.toContain(secret);
    }
  });
});
