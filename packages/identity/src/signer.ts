import {
  createHash,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
  sign,
  verify,
} from "node:crypto";

import { type EnvSource, parseEnv } from "@mcpshield/config/env";
import { z } from "zod";

import type {
  IdentityKeyErrorCode,
  IdentitySigner,
  IdentitySignerResult,
  IdentityVerifier,
  IdentityVerifierResult,
} from "./types";

/**
 * Ed25519 signing and verification on `node:crypto` (RFC 8032: signatures are deterministic, so
 * one set of claims and one key give one token). Same mechanics as the Evidence Passport signer,
 * copied rather than imported: identity must not depend on evidence.
 *
 * Only a public key comes from the environment. Identity verifies; it never signs in production,
 * so there is no private key to leak from a server's configuration. A signer is built from key
 * text handed over explicitly — by tests, and by the token issuer of a later step.
 *
 * Fail closed: no key, or a key of another type, yields a fixed code — never a verifier that
 * accepts everything. Key material never appears in codes, messages or result objects.
 */

const MAX_KEY_TEXT = 8_192;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64_URL = /^[A-Za-z0-9_-]+$/;
const HEX_32_BYTES = /^[0-9a-f]{64}$/;

function isKeyText(value: string): boolean {
  return value.length >= 1 && value.length <= MAX_KEY_TEXT;
}

/** The public key of the token issuer. Only the variable name ever leaves this module. */
export const IdentityVerifierEnvSchema = z
  .object({
    MCPSHIELD_IDENTITY_PUBLIC_KEY: z.string().refine(isKeyText, "must be a PEM or base64 key"),
  })
  .transform((env) => ({ publicKey: env.MCPSHIELD_IDENTITY_PUBLIC_KEY }));

/** PEM may arrive with its line breaks escaped as the two characters `\n`. */
function normalizeKeyText(text: string): string {
  return text.trim().replace(/\\n/g, "\n");
}

function decodeBinary(text: string): Buffer | undefined {
  if (HEX_32_BYTES.test(text)) {
    return Buffer.from(text, "hex");
  }
  if (BASE64.test(text) && text.length % 4 === 0) {
    return Buffer.from(text, "base64");
  }
  if (BASE64_URL.test(text)) {
    return Buffer.from(text, "base64url");
  }
  return undefined;
}

function importPrivateKey(text: string): KeyObject | undefined {
  const normalized = normalizeKeyText(text);
  if (normalized.length === 0 || normalized.length > MAX_KEY_TEXT) {
    return undefined;
  }
  try {
    let key: KeyObject;
    if (normalized.startsWith("-----BEGIN")) {
      key = createPrivateKey({ key: normalized, format: "pem" });
    } else {
      const bytes = decodeBinary(normalized);
      if (bytes === undefined) {
        return undefined;
      }
      const der = bytes.length === 32 ? Buffer.concat([PKCS8_ED25519_PREFIX, bytes]) : bytes;
      key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    }
    // `sign(null, …)` accepts other key types silently; only Ed25519 signs an identity token.
    return key.asymmetricKeyType === "ed25519" ? key : undefined;
  } catch {
    return undefined;
  }
}

function importPublicKey(text: string): KeyObject | undefined {
  const normalized = normalizeKeyText(text);
  if (normalized.length === 0 || normalized.length > MAX_KEY_TEXT) {
    return undefined;
  }
  try {
    let key: KeyObject;
    if (normalized.startsWith("-----BEGIN")) {
      // A private-key PEM would also yield a public key; a verifier must be handed a public key.
      if (!normalized.startsWith("-----BEGIN PUBLIC KEY-----")) {
        return undefined;
      }
      key = createPublicKey({ key: normalized, format: "pem" });
    } else {
      const bytes = decodeBinary(normalized);
      if (bytes === undefined) {
        return undefined;
      }
      const der = bytes.length === 32 ? Buffer.concat([SPKI_ED25519_PREFIX, bytes]) : bytes;
      key = createPublicKey({ key: der, format: "der", type: "spki" });
    }
    return key.asymmetricKeyType === "ed25519" ? key : undefined;
  } catch {
    return undefined;
  }
}

/** First 32 hex digits of SHA-256 over the public key's SPKI DER. */
function keyIdOf(publicKey: KeyObject): string {
  const der = publicKey.export({ format: "der", type: "spki" });
  return createHash("sha256").update(der).digest("hex").slice(0, 32);
}

function signerFor(privateKey: KeyObject): IdentitySigner {
  const publicKey = createPublicKey(privateKey);
  const keyId = keyIdOf(publicKey);
  return Object.freeze({
    algorithm: "ed25519" as const,
    keyId,
    sign: (message: Uint8Array): Uint8Array => new Uint8Array(sign(null, message, privateKey)),
  });
}

function verifierFor(publicKey: KeyObject): IdentityVerifier {
  const keyId = keyIdOf(publicKey);
  return Object.freeze({
    algorithm: "ed25519" as const,
    keyId,
    verify: (message: Uint8Array, signature: Uint8Array): boolean => {
      try {
        return verify(null, message, publicKey, signature);
      } catch {
        return false;
      }
    },
  });
}

function readEnv(
  source: EnvSource,
):
  | { readonly ok: true; readonly publicKey: string }
  | { readonly ok: false; readonly code: IdentityKeyErrorCode } {
  const raw = source["MCPSHIELD_IDENTITY_PUBLIC_KEY"];
  if (raw === undefined || raw.trim() === "") {
    return { ok: false, code: "missing_public_key" };
  }
  try {
    // The thrown error names variables; it is discarded so that only the fixed code leaves.
    return { ok: true, publicKey: parseEnv(IdentityVerifierEnvSchema, source).publicKey };
  } catch {
    return { ok: false, code: "invalid_public_key" };
  }
}

/** A verifier from `MCPSHIELD_IDENTITY_PUBLIC_KEY` (PEM SPKI, base64 DER or base64 raw key). */
export function createIdentityVerifier(source: EnvSource): IdentityVerifierResult {
  const env = readEnv(source);
  return env.ok ? createIdentityVerifierFromKeys({ publicKey: env.publicKey }) : env;
}

/** A verifier from key text: PEM, base64 (DER or raw) or 64 hex digits of the raw public key. */
export function createIdentityVerifierFromKeys(keys: {
  readonly publicKey: string;
}): IdentityVerifierResult {
  const key = importPublicKey(keys.publicKey);
  if (key === undefined) {
    return { ok: false, code: "invalid_public_key" };
  }
  try {
    return { ok: true, verifier: verifierFor(key) };
  } catch {
    return { ok: false, code: "invalid_public_key" };
  }
}

/**
 * Both ports from one private key. The control plane mints operator session tokens and verifies
 * them itself, so it holds one key and needs both halves; the public key is derived here rather
 * than configured twice, which removes the chance of configuring a mismatched pair.
 */
export function createIdentityKeyPairFromKeys(keys: { readonly privateKey: string }):
  | {
      readonly ok: true;
      readonly signer: IdentitySigner;
      readonly verifier: IdentityVerifier;
    }
  | { readonly ok: false; readonly code: IdentityKeyErrorCode } {
  const key = importPrivateKey(keys.privateKey);
  if (key === undefined) {
    return { ok: false, code: "invalid_private_key" };
  }
  try {
    return { ok: true, signer: signerFor(key), verifier: verifierFor(createPublicKey(key)) };
  } catch {
    return { ok: false, code: "invalid_private_key" };
  }
}

/**
 * A signer from key text: PEM, base64 (DER or raw seed) or 64 hex digits of the raw seed. For the
 * token issuer and for tests; a server that only verifies never builds one.
 */
export function createIdentitySignerFromKeys(keys: {
  readonly privateKey: string;
}): IdentitySignerResult {
  const key = importPrivateKey(keys.privateKey);
  if (key === undefined) {
    return { ok: false, code: "invalid_private_key" };
  }
  try {
    return { ok: true, signer: signerFor(key) };
  } catch {
    return { ok: false, code: "invalid_private_key" };
  }
}
