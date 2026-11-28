import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * TOTP (RFC 6238) as the second factor of an operator login. HMAC-SHA1 over a time counter, the
 * algorithm every authenticator app implements; in an air-gapped deployment there is no push
 * channel and no hardware token service, so this is the factor an operator can actually carry.
 *
 * A pure function of the secret, the code and the instant: no clock of its own, no state, no
 * replay memory (see the limitations — a code stays valid for its whole window). It never throws
 * and never reports anything but `valid`, so nothing about the secret or the expected code leaks
 * through a failure. The submitted code is compared in constant time against every code the
 * window admits, and the number of comparisons does not depend on which one matches.
 */

export const TOTP_DEFAULTS = Object.freeze({
  /** Seconds per time step. */
  step: 30,
  digits: 6,
  /** Steps accepted on each side of the current one, for clock drift between operator and server. */
  window: 1,
} as const);

export const TOTP_LIMITS = Object.freeze({
  minStep: 10,
  maxStep: 120,
  minDigits: 6,
  maxDigits: 8,
  maxWindow: 4,
  /** Base32 characters of a secret: 16 is 80 bits, the largest is 1024 bits. */
  minSecretChars: 16,
  maxSecretChars: 256,
} as const);

export type TotpOptions = {
  readonly step?: number;
  readonly digits?: number;
  readonly window?: number;
};

export type TotpResult = { readonly valid: boolean };

const INVALID: TotpResult = Object.freeze({ valid: false });
const VALID: TotpResult = Object.freeze({ valid: true });

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * RFC 4648 base32, uppercase only, optional trailing padding. `undefined` for anything else: a
 * secret that is not base32 is not a secret this function can use, and guessing is not an option.
 */
export function decodeBase32(secret: string): Uint8Array | undefined {
  const body = secret.replace(/=+$/, "");
  if (body.length < TOTP_LIMITS.minSecretChars || body.length > TOTP_LIMITS.maxSecretChars) {
    return undefined;
  }
  // Padding, when present, brings the length to a multiple of 8; `=` anywhere else is not padding.
  if (secret.length !== body.length && secret.length % 8 !== 0) {
    return undefined;
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of body) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) {
      return undefined;
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  // Whatever is left over must be padding bits, and padding bits are zero.
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) {
    return undefined;
  }
  return Uint8Array.from(bytes);
}

/** The 8-byte big-endian counter of HOTP (RFC 4226 §5.1). */
function counterBytes(counter: number): Uint8Array {
  const bytes = new Uint8Array(8);
  let remaining = counter;
  for (let index = 7; index >= 0; index -= 1) {
    bytes[index] = remaining % 256;
    remaining = Math.floor(remaining / 256);
  }
  return bytes;
}

/**
 * HOTP (RFC 4226 §5.3): dynamic truncation of the MAC, then the low `digits` decimal places.
 * Read through `readUInt8` and `readUInt32BE` rather than by index, because the two type
 * checkers in this repository disagree about whether a `Buffer` index can be `undefined`.
 */
function hotp(key: Uint8Array, counter: number, digits: number): string {
  const mac = createHmac("sha1", key).update(counterBytes(counter)).digest();
  // SHA-1 is 20 bytes and the offset is at most 15, so the four bytes are always inside the MAC.
  const offset = mac.readUInt8(mac.length - 1) & 0x0f;
  const truncated = mac.readUInt32BE(offset) & 0x7fff_ffff;
  return (truncated % 10 ** digits).toString().padStart(digits, "0");
}

type Settings = { readonly step: number; readonly digits: number; readonly window: number };

/** The fallback when the field is absent, `undefined` when it is present but not a whole number. */
function whole(raw: unknown, fallback: number): number | undefined {
  if (raw === undefined) {
    return fallback;
  }
  return typeof raw === "number" && Number.isInteger(raw) ? raw : undefined;
}

/** `unknown`, like everything else this module is handed: the options come from a caller too. */
function parseOptions(options: unknown): Settings | undefined {
  if (options === undefined) {
    return TOTP_DEFAULTS;
  }
  if (typeof options !== "object" || options === null) {
    return undefined;
  }
  const step = whole(Reflect.get(options, "step"), TOTP_DEFAULTS.step);
  const digits = whole(Reflect.get(options, "digits"), TOTP_DEFAULTS.digits);
  const window = whole(Reflect.get(options, "window"), TOTP_DEFAULTS.window);
  if (
    step === undefined ||
    digits === undefined ||
    window === undefined ||
    step < TOTP_LIMITS.minStep ||
    step > TOTP_LIMITS.maxStep ||
    digits < TOTP_LIMITS.minDigits ||
    digits > TOTP_LIMITS.maxDigits ||
    window < 0 ||
    window > TOTP_LIMITS.maxWindow
  ) {
    return undefined;
  }
  return { step, digits, window };
}

/**
 * `now` is unix **milliseconds**, as everywhere else in this package. Returns `{valid: false}`
 * for a malformed secret, a code of the wrong shape, an unusable clock or malformed options —
 * every refusal looks the same from outside.
 */
export function verifyTotp(
  secretBase32: unknown,
  code: unknown,
  now: unknown,
  options?: TotpOptions,
): TotpResult {
  try {
    const settings = parseOptions(options);
    if (settings === undefined || typeof secretBase32 !== "string" || typeof code !== "string") {
      return INVALID;
    }
    // Shape first: a code that is not `digits` decimal digits is refused before any HMAC runs.
    if (code.length !== settings.digits || !/^\d+$/.test(code)) {
      return INVALID;
    }
    if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0) {
      return INVALID;
    }
    const key = decodeBase32(secretBase32);
    if (key === undefined) {
      return INVALID;
    }
    const counter = Math.floor(now / 1000 / settings.step);
    const submitted = Buffer.from(code, "ascii");
    // Every candidate in the window is compared, and the result is accumulated, so neither the
    // time taken nor the number of comparisons says which step matched.
    let matched = 0;
    for (let offset = -settings.window; offset <= settings.window; offset += 1) {
      const step = counter + offset;
      if (step < 0) {
        continue;
      }
      const candidate = Buffer.from(hotp(key, step, settings.digits), "ascii");
      matched |=
        candidate.length === submitted.length && timingSafeEqual(candidate, submitted) ? 1 : 0;
    }
    return matched === 1 ? VALID : INVALID;
  } catch {
    return INVALID;
  }
}

/**
 * The `otpauth://` URI an authenticator app reads. Built here so the one place that shows a
 * secret to an operator does not assemble it by hand; the secret appears in the URI by necessity,
 * so a caller must treat the result as the secret itself.
 */
export function totpEnrollmentUri(input: {
  readonly issuer: string;
  readonly account: string;
  readonly secretBase32: string;
}): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.account)}`;
  const query = new URLSearchParams({
    secret: input.secretBase32,
    issuer: input.issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DEFAULTS.digits),
    period: String(TOTP_DEFAULTS.step),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}
