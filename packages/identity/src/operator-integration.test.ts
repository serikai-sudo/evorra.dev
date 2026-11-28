import { createHmac, randomBytes } from "node:crypto";

import { describe, expect, it } from "vitest";

import { createOperatorAuthFromEnv } from "./operator-env";
import { generateTotpSecret, hashPassword, verifyPassword } from "./operator-secrets";
import { signOperatorToken } from "./operator-token";
import { AUDIENCE, ISSUER, OTHER_AUDIENCE, RFC8032_TEST1, RFC8032_TEST2 } from "./test-support";
import { verifyTotp } from "./totp";

/**
 * The operator contour end to end, through the environment: the control plane reads its keys,
 * authenticates an operator with both factors, mints a session token, and authorises later
 * requests against it. Nothing here is mocked except the clock.
 */

const TOTP_KEY_HEX = randomBytes(32).toString("hex");
const PASSWORD = "correct horse battery staple";
const SUB = "aigerim@bank.example";

function envOf(overrides: Record<string, string | undefined> = {}): Record<string, string> {
  const base: Record<string, string | undefined> = {
    MCPSHIELD_OPERATOR_SESSION_KEY: RFC8032_TEST1.privateKey,
    MCPSHIELD_OPERATOR_AUDIENCE: AUDIENCE,
    MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: ISSUER,
    MCPSHIELD_OPERATOR_TOTP_KEY: TOTP_KEY_HEX,
    ...overrides,
  };
  return Object.fromEntries(
    Object.entries(base).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
}

/**
 * What an authenticator app would display: HOTP over the 30-second counter, written out from
 * RFC 6238 so the test does not ask the implementation what it expects of itself.
 */
function authenticatorCode(secretBase32: string, instant: number): string {
  const counter = Math.floor(instant / 1_000 / 30);
  const message = Buffer.alloc(8);
  message.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  message.writeUInt32BE(counter % 2 ** 32, 4);
  const mac = createHmac("sha1", decodeBase32(secretBase32)).update(message).digest();
  const offset = mac.readUInt8(mac.length - 1) & 0x0f;
  return ((mac.readUInt32BE(offset) & 0x7fff_ffff) % 1_000_000).toString().padStart(6, "0");
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function decodeBase32(secret: string): Buffer {
  let bits = "";
  for (const character of secret) {
    bits += BASE32_ALPHABET.indexOf(character).toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let at = 0; at + 8 <= bits.length; at += 8) {
    bytes.push(Number.parseInt(bits.slice(at, at + 8), 2));
  }
  return Buffer.from(bytes);
}

describe("operator contour: through the environment", () => {
  it("authenticates both factors, mints a token and authorises with it", () => {
    const contour = createOperatorAuthFromEnv(envOf());
    expect(contour.ok).toBe(true);
    if (!contour.ok) {
      throw new Error(contour.code);
    }

    // What the account record holds: a password hash and a wrapped TOTP seed, neither reversible
    // without, respectively, the password and the wrapping key.
    const seed = generateTotpSecret();
    const hashed = hashPassword(PASSWORD, { cost: 1_024 });
    const wrapped = contour.secrets.wrap(seed, SUB);
    if (!hashed.ok || !wrapped.ok) {
      throw new Error("account setup failed");
    }

    // Login: first factor.
    expect(verifyPassword(PASSWORD, hashed.encoded)).toBe(true);
    // Second factor, against the seed recovered from the record.
    const recovered = contour.secrets.unwrap(wrapped.wrapped, SUB);
    if (!recovered.ok) {
      throw new Error(recovered.code);
    }
    // The real clock: the environment path has no injectable one, which is the correct shape
    // for production and means this test exercises the same code a deployment runs.
    const now = Date.now();
    // The code the operator's authenticator would show at this instant, derived here from the
    // RFC definition rather than from the implementation under test.
    const code = authenticatorCode(recovered.secretBase32, now);
    expect(verifyTotp(recovered.secretBase32, code, now, { window: 0 })).toEqual({ valid: true });

    // Both factors presented, so the control plane mints a session token.
    const minted = signOperatorToken(
      {
        iss: contour.issuer,
        sub: SUB,
        aud: contour.audience,
        iat: now,
        exp: now + 600_000,
        roles: ["operator", "reviewer"],
        mfaVerified: true,
        jti: "session-1",
      },
      contour.signer,
    );
    if (!minted.ok) {
      throw new Error(minted.code);
    }

    // And authorises later requests against it, with the role checked per action.
    const resolver = createOperatorAuthFromEnv(envOf());
    if (!resolver.ok) {
      throw new Error(resolver.code);
    }
    const authorized = resolver.resolver.authorize(minted.token, "operator");
    expect(authorized.ok).toBe(true);
    if (!authorized.ok) {
      throw new Error(authorized.code);
    }
    expect(authorized.claims.sub).toBe(SUB);
    expect(resolver.resolver.authorize(minted.token, "admin")).toEqual({
      ok: false,
      code: "insufficient_role",
    });
  });

  it("refuses a session token minted for another control plane or by another key", () => {
    const contour = createOperatorAuthFromEnv(envOf());
    // Another deployment: its own session key and its own wrapping key, as the three keys are
    // three separate variables.
    const other = createOperatorAuthFromEnv(
      envOf({
        MCPSHIELD_OPERATOR_SESSION_KEY: RFC8032_TEST2.privateKey,
        MCPSHIELD_OPERATOR_TOTP_KEY: randomBytes(32).toString("hex"),
      }),
    );
    if (!contour.ok || !other.ok) {
      throw new Error("contour setup failed");
    }
    const now = Date.now();
    const claims = {
      iss: ISSUER,
      sub: SUB,
      aud: AUDIENCE,
      iat: now,
      exp: now + 600_000,
      roles: ["admin"],
      mfaVerified: true,
      jti: "session-2",
    };
    const mine = signOperatorToken(claims, contour.signer);
    const theirs = signOperatorToken(claims, other.signer);
    const forAnother = signOperatorToken({ ...claims, aud: OTHER_AUDIENCE }, contour.signer);
    if (!mine.ok || !theirs.ok || !forAnother.ok) {
      throw new Error("minting failed");
    }
    // Another deployment's key does not authenticate here, and this deployment's own token does
    // not authenticate there: two separate contours.
    expect(contour.resolver.authorize(theirs.token, "any")).toEqual({
      ok: false,
      code: "bad_signature",
    });
    expect(other.resolver.authorize(mine.token, "any")).toEqual({
      ok: false,
      code: "bad_signature",
    });
    expect(contour.resolver.authorize(forAnother.token, "any")).toEqual({
      ok: false,
      code: "audience_mismatch",
    });
    // A wrapped seed does not travel between deployments either.
    const seed = generateTotpSecret();
    const wrapped = contour.secrets.wrap(seed, SUB);
    if (!wrapped.ok) {
      throw new Error(wrapped.code);
    }
    expect(other.secrets.unwrap(wrapped.wrapped, SUB).ok).toBe(false);
    // Nor between accounts of one deployment: the seed is additional data of its own account.
    expect(contour.secrets.unwrap(wrapped.wrapped, "someone-else@bank.example").ok).toBe(false);
    expect(contour.secrets.unwrap(wrapped.wrapped, SUB).ok).toBe(true);
    // And the configuration carries no key material at all, so serialising it discloses nothing.
    expect(JSON.stringify(contour)).not.toContain("totpKey");
  });

  it.each([
    ["missing_operator_audience", { MCPSHIELD_OPERATOR_AUDIENCE: undefined }],
    ["invalid_operator_audience", { MCPSHIELD_OPERATOR_AUDIENCE: "*" }],
    ["missing_operator_trusted_issuers", { MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: undefined }],
    ["invalid_operator_trusted_issuers", { MCPSHIELD_OPERATOR_TRUSTED_ISSUERS: "a‮b" }],
    ["invalid_operator_max_ttl_ms", { MCPSHIELD_OPERATOR_MAX_TTL_MS: "59999" }],
    ["invalid_operator_max_ttl_ms", { MCPSHIELD_OPERATOR_MAX_TTL_MS: "not-a-number" }],
    ["missing_operator_totp_key", { MCPSHIELD_OPERATOR_TOTP_KEY: undefined }],
    ["invalid_operator_totp_key", { MCPSHIELD_OPERATOR_TOTP_KEY: "deadbeef" }],
    ["invalid_private_key", { MCPSHIELD_OPERATOR_SESSION_KEY: undefined }],
    ["invalid_private_key", { MCPSHIELD_OPERATOR_SESSION_KEY: "not-a-key" }],
  ])("fails closed with %s, naming the variable and no value", (code, overrides) => {
    const result = createOperatorAuthFromEnv(envOf(overrides));
    expect(result).toEqual({ ok: false, code });
    // The refusal carries the code alone: no key material, no audience, no issuer.
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(TOTP_KEY_HEX);
    expect(serialized).not.toContain(RFC8032_TEST1.privateKey.slice(0, 16));
  });

  it("accepts the ttl at both ends of its range and defaults in between", () => {
    const low = createOperatorAuthFromEnv(envOf({ MCPSHIELD_OPERATOR_MAX_TTL_MS: "60000" }));
    const high = createOperatorAuthFromEnv(envOf({ MCPSHIELD_OPERATOR_MAX_TTL_MS: "3600000" }));
    const none = createOperatorAuthFromEnv(envOf());
    expect([low.ok, high.ok, none.ok]).toEqual([true, true, true]);
  });
});
