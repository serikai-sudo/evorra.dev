import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  createEd25519Signer,
  createEd25519SignerFromKeys,
  createEd25519Verifier,
  createEd25519VerifierFromKeys,
} from "./signer";
import { RFC8032_TEST1, RFC8032_TEST2 } from "./test-support";

const TEXT = new TextEncoder();

function signer(privateKey: string) {
  const result = createEd25519SignerFromKeys({ privateKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.signer;
}

function verifier(publicKey: string) {
  const result = createEd25519VerifierFromKeys({ publicKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.verifier;
}

/** The RFC 8032 TEST 1 key in every spelling the environment may carry. */
function spellings() {
  const privateKey = createPrivateKey({
    key: {
      kty: "OKP",
      crv: "Ed25519",
      d: Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64url"),
      x: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64url"),
    },
    format: "jwk",
  });
  const publicKey = createPublicKey(privateKey);
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  return {
    private: {
      pem: privatePem,
      escapedPem: privatePem.replace(/\n/g, "\\n"),
      derBase64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
      rawBase64: Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64"),
      hex: RFC8032_TEST1.privateKey,
    },
    public: {
      pem: publicPem,
      derBase64: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
      rawBase64: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64"),
      rawBase64Url: Buffer.from(RFC8032_TEST1.publicKey, "hex").toString("base64url"),
      hex: RFC8032_TEST1.publicKey,
    },
  };
}

describe("Ed25519 signer and verifier", () => {
  it("reproduces the RFC 8032 TEST 1 signature byte for byte and verifies it", () => {
    const signature = signer(RFC8032_TEST1.privateKey).sign(new Uint8Array(0));
    expect(Buffer.from(signature).toString("hex")).toBe(RFC8032_TEST1.emptyMessageSignature);
    expect(verifier(RFC8032_TEST1.publicKey).verify(new Uint8Array(0), signature)).toBe(true);
    // Deterministic: the same message signs to the same bytes.
    const message = TEXT.encode("passport");
    expect(signer(RFC8032_TEST1.privateKey).sign(message)).toEqual(
      signer(RFC8032_TEST1.privateKey).sign(message),
    );
  });

  it("rejects a forged or truncated signature and a signature over another message", () => {
    const message = TEXT.encode("passport");
    const signature = signer(RFC8032_TEST1.privateKey).sign(message);
    const check = verifier(RFC8032_TEST1.publicKey);
    const flipped = new Uint8Array(signature);
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;
    expect(check.verify(message, flipped)).toBe(false);
    expect(check.verify(message, signature.slice(0, 63))).toBe(false);
    expect(check.verify(TEXT.encode("passporT"), signature)).toBe(false);
    expect(check.verify(message, new Uint8Array(64))).toBe(false);
  });

  it("rejects a signature made with someone else's key, and the key ids differ", () => {
    const message = TEXT.encode("passport");
    const foreign = signer(RFC8032_TEST2.privateKey).sign(message);
    expect(verifier(RFC8032_TEST1.publicKey).verify(message, foreign)).toBe(false);
    expect(verifier(RFC8032_TEST2.publicKey).verify(message, foreign)).toBe(true);
    expect(signer(RFC8032_TEST1.privateKey).keyId).not.toBe(signer(RFC8032_TEST2.privateKey).keyId);
  });

  it("accepts the private key as PEM (also with escaped line breaks), base64 DER, base64 seed and hex", () => {
    const forms = spellings().private;
    const ids = new Set<string>();
    for (const [name, text] of Object.entries(forms)) {
      const result = createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: text });
      expect(result.ok, name).toBe(true);
      if (result.ok) {
        ids.add(result.signer.keyId);
        expect(Buffer.from(result.signer.sign(new Uint8Array(0))).toString("hex")).toBe(
          RFC8032_TEST1.emptyMessageSignature,
        );
      }
    }
    expect(ids.size).toBe(1);
    expect([...ids][0]).toMatch(/^[0-9a-f]{32}$/);
  });

  it("accepts the public key as PEM, base64 DER, base64 raw, base64url raw and hex, with the signer's key id", () => {
    const forms = spellings().public;
    const expected = signer(RFC8032_TEST1.privateKey).keyId;
    for (const [name, text] of Object.entries(forms)) {
      const result = createEd25519Verifier({ MCPSHIELD_EVIDENCE_PUBLIC_KEY: text });
      expect(result.ok, name).toBe(true);
      if (result.ok) {
        expect(result.verifier.keyId).toBe(expected);
        expect(
          result.verifier.verify(
            new Uint8Array(0),
            new Uint8Array(Buffer.from(RFC8032_TEST1.emptyMessageSignature, "hex")),
          ),
        ).toBe(true);
      }
    }
  });

  it("fails closed on a missing, empty, malformed or non-Ed25519 key", () => {
    expect(createEd25519Signer({})).toEqual({ ok: false, code: "missing_private_key" });
    expect(createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: "   " })).toEqual({
      ok: false,
      code: "missing_private_key",
    });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPrivate = rsa.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const rsaPublic = rsa.publicKey.export({ format: "pem", type: "spki" }).toString();
    for (const bad of [
      "not a key",
      "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
      Buffer.alloc(31).toString("base64"),
      "zz".repeat(32),
      rsaPrivate,
      "x".repeat(9_000),
    ]) {
      expect(createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: bad })).toEqual({
        ok: false,
        code: "invalid_private_key",
      });
    }
    expect(createEd25519Verifier({})).toEqual({ ok: false, code: "missing_public_key" });
    for (const bad of [
      "not a key",
      rsaPublic,
      Buffer.alloc(33).toString("base64"),
      RFC8032_TEST1.privateKey.slice(1),
    ]) {
      expect(createEd25519Verifier({ MCPSHIELD_EVIDENCE_PUBLIC_KEY: bad })).toEqual({
        ok: false,
        code: "invalid_public_key",
      });
    }
    // A public key offered as the private key is not a private key.
    expect(createEd25519SignerFromKeys({ privateKey: spellings().public.pem })).toEqual({
      ok: false,
      code: "invalid_private_key",
    });
  });

  it("never echoes key material: results and errors carry codes only", () => {
    const forms = spellings().private;
    const serialized = JSON.stringify([
      createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: forms.pem }),
      createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: `${forms.pem}garbage` }),
      createEd25519Signer({ MCPSHIELD_EVIDENCE_PRIVATE_KEY: forms.hex }),
      createEd25519SignerFromKeys({ privateKey: "broken" }),
    ]);
    for (const secret of [forms.hex, forms.rawBase64, forms.derBase64, "BEGIN PRIVATE KEY"]) {
      expect(serialized).not.toContain(secret);
    }
    expect(Object.keys(signer(RFC8032_TEST1.privateKey))).toEqual(["algorithm", "keyId", "sign"]);
  });

  it("ignores unrelated variables and keeps the signer frozen", () => {
    const result = createEd25519Signer({
      MCPSHIELD_EVIDENCE_PRIVATE_KEY: RFC8032_TEST1.privateKey,
      UNRELATED: "value",
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(Object.isFrozen(result.signer)).toBe(true);
      expect(result.signer.algorithm).toBe("ed25519");
    }
  });
});
