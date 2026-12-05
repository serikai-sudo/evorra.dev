import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";

import { isCanonicalSubject } from "./operator-token";

/**
 * The two secrets of an operator account: the password they know and the TOTP seed their
 * authenticator holds. Both are handled here so that exactly one file in the repository touches
 * them, and nothing in it ever returns, logs or formats either one.
 *
 * The password is stored as a self-describing scrypt string, so the parameters travel with the
 * hash and can be raised later without a migration. The TOTP seed is stored encrypted: a reader
 * who gets `SELECT` on `operator_accounts` still cannot mint codes. The wrapping key is derived
 * from its **own** environment variable, never from the Ed25519 signing key of the evidence
 * artefacts: a login path is executed constantly and must not be able to leak the key that signs
 * passports, manifests, checkpoints and policy versions.
 */

export const SCRYPT_DEFAULTS = Object.freeze({
  /** OWASP 2024 guidance for interactive logins; ~17 MiB, inside Node's default `maxmem`. */
  cost: 16_384,
  blockSize: 8,
  parallelization: 1,
  keyLength: 32,
  saltLength: 16,
} as const);

export const SECRET_LIMITS = Object.freeze({
  minPasswordLength: 12,
  maxPasswordLength: 1_024,
  /** HKDF input keying material, raw bytes after decoding. */
  minWrapKeyBytes: 32,
  wrapSaltLength: 16,
  wrapIvLength: 12,
  wrapTagLength: 16,
  maxWrappedBytes: 1_024,
  minCost: 1_024,
  maxCost: 1_048_576,
  /**
   * The record carries its own parameters so the cost can be raised later, but those parameters
   * come out of the database, so they also bound the work one login attempt can demand. `p` and
   * `r` multiply the time without strengthening the hash the way `N` does: at `p=16` a record
   * costs about fifteen times the nominal one (measured), and `verifyPassword` is synchronous.
   */
  maxBlockSize: 16,
  maxParallelization: 2,
  /**
   * `N * r` bounds the memory scrypt asks for, at 128 bytes each: this is the production shape's
   * own 16 MiB, so no record can demand more memory than the default parameters do.
   *
   * It does not make every accepted triple runnable — scrypt itself also requires `N < 2^(16r)`,
   * so `N=131072, r=1` throws however much memory is free (measured) — and a throw would answer
   * *fast*, which is the timing channel `equalWorkFalse` closes. The KDF call therefore has its
   * own catch that goes through the equal-work path, and this bound is simply a memory ceiling.
   */
  maxCostTimesBlockSize: 131_072,
} as const);

/** HKDF info: the wrapping key is bound to this purpose and to no other. */
export const TOTP_WRAP_DOMAIN = "mcpshield-operator/totp-wrap-v1";

export type ScryptParams = {
  readonly cost?: number;
  readonly blockSize?: number;
  readonly parallelization?: number;
};

export type OperatorSecretErrorCode =
  "invalid_password" | "invalid_secret" | "invalid_key" | "invalid_params" | "crypto_failed";

export type PasswordHashResult =
  | { readonly ok: true; readonly encoded: string }
  | { readonly ok: false; readonly code: OperatorSecretErrorCode };

export type WrapResult =
  | { readonly ok: true; readonly wrapped: Uint8Array }
  | { readonly ok: false; readonly code: OperatorSecretErrorCode };

export type UnwrapResult =
  | { readonly ok: true; readonly secretBase32: string }
  | { readonly ok: false; readonly code: OperatorSecretErrorCode };

type Params = {
  readonly cost: number;
  readonly blockSize: number;
  readonly parallelization: number;
};

function parseParams(params: ScryptParams | undefined): Params | undefined {
  const cost = params?.cost ?? SCRYPT_DEFAULTS.cost;
  const blockSize = params?.blockSize ?? SCRYPT_DEFAULTS.blockSize;
  const parallelization = params?.parallelization ?? SCRYPT_DEFAULTS.parallelization;
  const isPowerOfTwo = Number.isInteger(cost) && cost > 1 && (cost & (cost - 1)) === 0;
  if (
    !isPowerOfTwo ||
    cost < SECRET_LIMITS.minCost ||
    cost > SECRET_LIMITS.maxCost ||
    !Number.isInteger(blockSize) ||
    blockSize < 1 ||
    blockSize > SECRET_LIMITS.maxBlockSize ||
    !Number.isInteger(parallelization) ||
    parallelization < 1 ||
    parallelization > SECRET_LIMITS.maxParallelization ||
    cost * blockSize > SECRET_LIMITS.maxCostTimesBlockSize
  ) {
    return undefined;
  }
  return { cost, blockSize, parallelization };
}

/**
 * The same work a real comparison costs, for the paths where there is no usable record: a stored
 * record that is malformed, or truncated, or absent would otherwise answer instantly and tell a
 * caller that this account has no hash to check. The parameters are the defaults, which is what
 * every record in this system carries; a record deliberately stored with other parameters is
 * still distinguishable by timing, and a login path that must hide even that belongs with the
 * single-shape login of step 20b.
 */
const TIMING_SALT = Buffer.alloc(SCRYPT_DEFAULTS.saltLength);

function equalWorkFalse(password: string): false {
  try {
    scryptSync(password, TIMING_SALT, SCRYPT_DEFAULTS.keyLength, {
      N: SCRYPT_DEFAULTS.cost,
      r: SCRYPT_DEFAULTS.blockSize,
      p: SCRYPT_DEFAULTS.parallelization,
    });
  } catch {
    // Nothing to report: the answer is `false` either way.
  }
  return false;
}

function isUsablePassword(password: unknown): password is string {
  return (
    typeof password === "string" &&
    password.length >= SECRET_LIMITS.minPasswordLength &&
    password.length <= SECRET_LIMITS.maxPasswordLength
  );
}

/** `scrypt$cost$blockSize$parallelization$salt$hash`, both tails base64. Never throws. */
export function hashPassword(password: unknown, params?: ScryptParams): PasswordHashResult {
  try {
    if (!isUsablePassword(password)) {
      return { ok: false, code: "invalid_password" };
    }
    const settings = parseParams(params);
    if (settings === undefined) {
      return { ok: false, code: "invalid_params" };
    }
    const salt = randomBytes(SCRYPT_DEFAULTS.saltLength);
    const hash = scryptSync(password, salt, SCRYPT_DEFAULTS.keyLength, {
      N: settings.cost,
      r: settings.blockSize,
      p: settings.parallelization,
    });
    const encoded = [
      "scrypt",
      String(settings.cost),
      String(settings.blockSize),
      String(settings.parallelization),
      salt.toString("base64"),
      hash.toString("base64"),
    ].join("$");
    return { ok: true, encoded };
  } catch {
    return { ok: false, code: "crypto_failed" };
  }
}

/**
 * True only when the password reproduces the stored hash. Comparison is constant time, and every
 * other outcome — malformed record, unusable password, failure inside the KDF — is `false`: a
 * caller must not be able to tell a bad record from a bad password.
 */
export function verifyPassword(password: unknown, encoded: unknown): boolean {
  try {
    // The caller knows their own password, so refusing it costs no information.
    if (!isUsablePassword(password)) {
      return false;
    }
    if (typeof encoded !== "string") {
      return equalWorkFalse(password);
    }
    const parts = encoded.split("$");
    const [scheme, cost, blockSize, parallelization, saltText, hashText] = parts;
    if (parts.length !== 6 || scheme !== "scrypt") {
      return equalWorkFalse(password);
    }
    const settings = parseParams({
      cost: Number(cost),
      blockSize: Number(blockSize),
      parallelization: Number(parallelization),
    });
    if (settings === undefined || saltText === undefined || hashText === undefined) {
      return equalWorkFalse(password);
    }
    const salt = Buffer.from(saltText, "base64");
    const expected = Buffer.from(hashText, "base64");
    if (
      salt.length !== SCRYPT_DEFAULTS.saltLength ||
      expected.length !== SCRYPT_DEFAULTS.keyLength
    ) {
      return equalWorkFalse(password);
    }
    let actual: Buffer;
    try {
      actual = scryptSync(password, salt, expected.length, {
        N: settings.cost,
        r: settings.blockSize,
        p: settings.parallelization,
      });
    } catch {
      // Parameters scrypt itself refuses, such as `N=131072, r=1`. Equal work, like every other
      // way of giving up on the stored record.
      return equalWorkFalse(password);
    }
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function wrapKey(ikm: Uint8Array, salt: Uint8Array): Uint8Array {
  return new Uint8Array(hkdfSync("sha256", ikm, salt, TOTP_WRAP_DOMAIN, 32));
}

/**
 * The account a wrapped seed belongs to, as GCM additional data. Only a canonical subject is
 * accepted, so the same human cannot have one blob under two spellings of their address.
 */
function subjectAad(accountSub: unknown): Buffer | undefined {
  if (typeof accountSub !== "string" || !isCanonicalSubject(accountSub)) {
    return undefined;
  }
  return Buffer.from(accountSub, "utf8");
}

function keyMaterial(key: unknown): Uint8Array | undefined {
  if (!(key instanceof Uint8Array) || key.length < SECRET_LIMITS.minWrapKeyBytes) {
    return undefined;
  }
  // A key of one repeated byte — all zeros above all — is a placeholder someone forgot to fill
  // in, not a key. It is cheap to refuse and expensive to discover later.
  const first = key[0];
  return key.every((byte) => byte === first) ? undefined : key;
}

/**
 * Encrypts a base32 TOTP seed for one account. Layout: `salt(16) | iv(12) | tag(16) | ciphertext`.
 * The HKDF salt is fresh per secret, so two accounts with the same seed do not share a ciphertext.
 *
 * `accountSub` is the GCM additional data, so the blob belongs to that account and to no other.
 * Without it, anyone who can INSERT a row could create an `admin` account and give it the wrapped
 * seed copied from their own ordinary account — the ciphertext would decrypt, and the second
 * factor would be one they already hold.
 */
export function wrapTotpSecret(
  secretBase32: unknown,
  key: unknown,
  accountSub: unknown,
): WrapResult {
  try {
    const ikm = keyMaterial(key);
    if (ikm === undefined) {
      return { ok: false, code: "invalid_key" };
    }
    if (typeof secretBase32 !== "string" || secretBase32.length === 0) {
      return { ok: false, code: "invalid_secret" };
    }
    const aad = subjectAad(accountSub);
    if (aad === undefined) {
      return { ok: false, code: "invalid_params" };
    }
    const salt = randomBytes(SECRET_LIMITS.wrapSaltLength);
    const iv = randomBytes(SECRET_LIMITS.wrapIvLength);
    const cipher = createCipheriv("aes-256-gcm", wrapKey(ikm, salt), iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([
      cipher.update(Buffer.from(secretBase32, "utf8")),
      cipher.final(),
    ]);
    const wrapped = Buffer.concat([salt, iv, cipher.getAuthTag(), ciphertext]);
    if (wrapped.length > SECRET_LIMITS.maxWrappedBytes) {
      return { ok: false, code: "invalid_secret" };
    }
    return { ok: true, wrapped: new Uint8Array(wrapped) };
  } catch {
    return { ok: false, code: "crypto_failed" };
  }
}

/**
 * The inverse, for the account the seed was wrapped for. A tampered ciphertext, a tampered tag,
 * the wrong key and the wrong account all fail the same way.
 */
export function unwrapTotpSecret(
  wrapped: unknown,
  key: unknown,
  accountSub: unknown,
): UnwrapResult {
  try {
    const ikm = keyMaterial(key);
    if (ikm === undefined) {
      return { ok: false, code: "invalid_key" };
    }
    if (!(wrapped instanceof Uint8Array)) {
      return { ok: false, code: "invalid_secret" };
    }
    const aad = subjectAad(accountSub);
    if (aad === undefined) {
      return { ok: false, code: "invalid_params" };
    }
    const header =
      SECRET_LIMITS.wrapSaltLength + SECRET_LIMITS.wrapIvLength + SECRET_LIMITS.wrapTagLength;
    if (wrapped.length <= header || wrapped.length > SECRET_LIMITS.maxWrappedBytes) {
      return { ok: false, code: "invalid_secret" };
    }
    const buffer = Buffer.from(wrapped);
    const salt = buffer.subarray(0, SECRET_LIMITS.wrapSaltLength);
    const iv = buffer.subarray(
      SECRET_LIMITS.wrapSaltLength,
      SECRET_LIMITS.wrapSaltLength + SECRET_LIMITS.wrapIvLength,
    );
    const tag = buffer.subarray(SECRET_LIMITS.wrapSaltLength + SECRET_LIMITS.wrapIvLength, header);
    const decipher = createDecipheriv("aes-256-gcm", wrapKey(ikm, salt), iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(buffer.subarray(header)),
      decipher.final(),
    ]).toString("utf8");
    return { ok: true, secretBase32: plaintext };
  } catch {
    // An authentication failure is indistinguishable from a malformed record on purpose.
    return { ok: false, code: "crypto_failed" };
  }
}

/**
 * A fresh base32 TOTP seed, 160 bits as RFC 4226 §4 recommends.
 *
 * The source of randomness is injectable so that a caller which must be reproducible under test —
 * the enrolment half of an invitation claim — can pin the seed without a second base32 encoder
 * existing in the repository. Production passes nothing and gets `randomBytes`.
 */
export function generateTotpSecret(random: (bytes: number) => Uint8Array = randomBytes): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = random(20);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet.charAt((value >>> bits) & 31);
    }
  }
  if (bits > 0) {
    out += alphabet.charAt((value << (5 - bits)) & 31);
  }
  return out;
}

/**
 * The wrapping key as a port rather than as bytes. Whoever configures the contour gets two
 * functions and no key material: a structured log, an error reporter or a `JSON.stringify` of the
 * configuration cannot disclose the key that protects every TOTP seed in the deployment.
 */
export type OperatorSecretsPort = {
  readonly wrap: (secretBase32: unknown, accountSub: unknown) => WrapResult;
  readonly unwrap: (wrapped: unknown, accountSub: unknown) => UnwrapResult;
};

export function createOperatorSecretsPort(key: Uint8Array): OperatorSecretsPort {
  const held = Uint8Array.prototype.slice.call(key);
  return Object.freeze({
    wrap: (secretBase32: unknown, accountSub: unknown): WrapResult =>
      wrapTotpSecret(secretBase32, held, accountSub),
    unwrap: (wrapped: unknown, accountSub: unknown): UnwrapResult =>
      unwrapTotpSecret(wrapped, held, accountSub),
  });
}
