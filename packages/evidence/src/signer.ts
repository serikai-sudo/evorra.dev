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

import type { Signer, SignerErrorCode, SignerResult, Verifier, VerifierResult } from "./types";

/**
 * Ed25519 signing and verification on `node:crypto` (RFC 8032: signatures are deterministic, so
 * one input, one clock and one key give one passport). Keys come from the environment (an
 * operator hands them over offline) or from explicit key text. Fail closed: no key or a key of
 * another type yields a fixed code, never a signer that produces an unsigned passport. Key
 * material never appears in codes, messages or result objects.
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

/** Environment of a signer (producer side). Only the variable name ever leaves this module. */
export const EvidenceSignerEnvSchema = z
  .object({
    MCPSHIELD_EVIDENCE_PRIVATE_KEY: z.string().refine(isKeyText, "must be a PEM or base64 key"),
  })
  .transform((env) => ({ privateKey: env.MCPSHIELD_EVIDENCE_PRIVATE_KEY }));

/** Environment of a verifier (regulator side). */
export const EvidenceVerifierEnvSchema = z
  .object({
    MCPSHIELD_EVIDENCE_PUBLIC_KEY: z.string().refine(isKeyText, "must be a PEM or base64 key"),
  })
  .transform((env) => ({ publicKey: env.MCPSHIELD_EVIDENCE_PUBLIC_KEY }));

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
    // `sign(null, …)` accepts other key types silently; only Ed25519 is a passport key.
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

function signerFor(privateKey: KeyObject): Signer {
  const publicKey = createPublicKey(privateKey);
  const keyId = keyIdOf(publicKey);
  return Object.freeze({
    algorithm: "ed25519" as const,
    keyId,
    sign: (message: Uint8Array): Uint8Array => new Uint8Array(sign(null, message, privateKey)),
  });
}

function verifierFor(publicKey: KeyObject): Verifier {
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

function readEnv<TSchema extends z.ZodType>(
  schema: TSchema,
  source: EnvSource,
  variable: string,
  missing: SignerErrorCode,
  invalid: SignerErrorCode,
):
  | { readonly ok: true; readonly value: z.output<TSchema> }
  | { readonly ok: false; readonly code: SignerErrorCode } {
  const raw = source[variable];
  if (raw === undefined || raw.trim() === "") {
    return { ok: false, code: missing };
  }
  try {
    return { ok: true, value: parseEnv(schema, source) };
  } catch {
    return { ok: false, code: invalid };
  }
}

/** A signer from `MCPSHIELD_EVIDENCE_PRIVATE_KEY` (PEM PKCS#8, base64 DER or base64 raw seed). */
export function createEd25519Signer(source: EnvSource): SignerResult {
  const env = readEnv(
    EvidenceSignerEnvSchema,
    source,
    "MCPSHIELD_EVIDENCE_PRIVATE_KEY",
    "missing_private_key",
    "invalid_private_key",
  );
  if (!env.ok) {
    return env;
  }
  return createEd25519SignerFromKeys({ privateKey: env.value.privateKey });
}

/** A verifier from `MCPSHIELD_EVIDENCE_PUBLIC_KEY` (PEM SPKI, base64 DER or base64 raw key). */
export function createEd25519Verifier(source: EnvSource): VerifierResult {
  const env = readEnv(
    EvidenceVerifierEnvSchema,
    source,
    "MCPSHIELD_EVIDENCE_PUBLIC_KEY",
    "missing_public_key",
    "invalid_public_key",
  );
  if (!env.ok) {
    return env;
  }
  return createEd25519VerifierFromKeys({ publicKey: env.value.publicKey });
}

/** A signer from key text: PEM, base64 (DER or raw seed) or 64 hex digits of the raw seed. */
export function createEd25519SignerFromKeys(keys: { readonly privateKey: string }): SignerResult {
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

/** A verifier from key text: PEM, base64 (DER or raw) or 64 hex digits of the raw public key. */
export function createEd25519VerifierFromKeys(keys: {
  readonly publicKey: string;
}): VerifierResult {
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
