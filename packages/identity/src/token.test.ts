import { describe, expect, it } from "vitest";

import {
  HEADER_SEGMENT,
  IDENTITY_TOKEN_VERSION,
  signToken,
  SIGNING_DOMAIN,
  TOKEN_LIMITS,
  verifyToken,
} from "./token";
import {
  AUDIENCE,
  claimsOf,
  FIXED_NOW,
  FOREIGN_VERIFIER,
  TEST_SIGNER,
  TEST_VERIFIER,
  tokenOf,
} from "./test-support";

const TEXT = new TextEncoder();
const BASE64_URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function codeOf(token: unknown, now: number = FIXED_NOW): string {
  const result = verifyToken(token, TEST_VERIFIER, now);
  return result.ok ? "ok" : result.code;
}

/** Signs a payload text as given, so a token can carry a valid signature over odd bytes. */
function tokenOverPayload(payloadText: string): string {
  const payload = Buffer.from(payloadText, "utf8").toString("base64url");
  const signature = Buffer.from(
    TEST_SIGNER.sign(TEXT.encode(`${SIGNING_DOMAIN}${HEADER_SEGMENT}.${payload}`)),
  ).toString("base64url");
  return `${HEADER_SEGMENT}.${payload}.${signature}`;
}

function segmentsOf(token: string): readonly [string, string, string] {
  const [header, payload, signature] = token.split(".");
  if (header === undefined || payload === undefined || signature === undefined) {
    throw new Error("segments");
  }
  return [header, payload, signature];
}

describe("identity tokens", () => {
  it("signs and verifies a round trip, with one fixed header", () => {
    const claims = claimsOf();
    const signed = signToken(claims, TEST_SIGNER);
    expect(signed.ok).toBe(true);
    if (!signed.ok) {
      throw new Error(signed.code);
    }
    const [header, payload, signature] = segmentsOf(signed.token);
    expect(header).toBe(HEADER_SEGMENT);
    expect(JSON.parse(Buffer.from(header, "base64url").toString("utf8"))).toEqual({
      alg: "EdDSA",
      typ: IDENTITY_TOKEN_VERSION,
    });
    expect(payload.length).toBeGreaterThan(0);
    expect(Buffer.from(signature, "base64url")).toHaveLength(64);
    const verified = verifyToken(signed.token, TEST_VERIFIER, FIXED_NOW);
    expect(verified.ok).toBe(true);
    if (!verified.ok) {
      throw new Error(verified.code);
    }
    expect(verified.claims).toEqual(claims);
  });

  it("rejects a tampered payload or signature, and another issuer's key", () => {
    const token = tokenOf();
    const [header, payload, signature] = segmentsOf(token);
    const otherPayload = Buffer.from(
      JSON.stringify(claimsOf({ sub: "agent-elevated" })),
      "utf8",
    ).toString("base64url");
    expect(codeOf(`${header}.${otherPayload}.${signature}`)).toBe("bad_signature");
    const flipped = `${signature.slice(0, -1)}${signature.endsWith("A") ? "B" : "A"}`;
    expect(codeOf(`${header}.${payload}.${flipped}`)).toBe("bad_signature");
    expect(codeOf(`${header}.${payload}.${signature.slice(0, 40)}`)).toBe("bad_signature");
    const foreign = verifyToken(token, FOREIGN_VERIFIER, FIXED_NOW);
    expect(foreign.ok ? "ok" : foreign.code).toBe("bad_signature");
  });

  it("tells another algorithm from a malformed header, and refuses both", () => {
    const [, payload, signature] = segmentsOf(tokenOf());
    const headerWith = (value: unknown): string =>
      Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
    expect(
      codeOf(
        `${headerWith({ alg: "RS256", typ: IDENTITY_TOKEN_VERSION })}.${payload}.${signature}`,
      ),
    ).toBe("unsupported_alg");
    expect(codeOf(`${headerWith({ alg: "none" })}.${payload}.${signature}`)).toBe(
      "unsupported_alg",
    );
    // The same algorithm with an extra member is still not the one header.
    expect(
      codeOf(
        `${headerWith({ alg: "EdDSA", typ: IDENTITY_TOKEN_VERSION, kid: "k" })}.${payload}.${signature}`,
      ),
    ).toBe("invalid_format");
    expect(codeOf(`${headerWith(["EdDSA"])}.${payload}.${signature}`)).toBe("invalid_format");
    expect(codeOf(`Zm9v.${payload}.${signature}`)).toBe("invalid_format");
  });

  it("refuses a payload that is not in canonical form, however valid its signature", () => {
    // Reordered keys: the claims are the same, the bytes are not the ones the issuer would sign.
    const reordered = `{"jti":"t-1","iss":"idp.bank.internal","sub":"agent-credit-1","aud":"${AUDIENCE}","exp":${String(FIXED_NOW + 120_000)},"iat":${String(FIXED_NOW - 60_000)},"scopes":["dossier.read"],"delegationDepth":1,"agentLabels":["credit_officer"],"onBehalfOf":{"userId":"u-42","roles":["credit_officer"],"branch":"almaty"}}`;
    expect(JSON.parse(reordered)).toEqual(claimsOf());
    expect(codeOf(tokenOverPayload(reordered))).toBe("invalid_format");
    // Whitespace is not canonical either.
    expect(codeOf(tokenOverPayload(` ${JSON.stringify(claimsOf())}`))).toBe("invalid_format");
  });

  it("refuses a segment that is not in canonical base64url", () => {
    const [header, payload, signature] = segmentsOf(tokenOf());
    expect(codeOf(`${header}.${payload}=.${signature}`)).toBe("invalid_format");
    expect(codeOf(`${header}.${payload}.${signature}==`)).toBe("invalid_format");
    expect(
      codeOf(`${header}.${Buffer.from(payload, "base64url").toString("base64")}.${signature}`),
    ).toBe("invalid_format");
    // A trailing character whose unused bits differ decodes to the same bytes: a second spelling
    // of one signature. It is refused rather than accepted as an equal token.
    const bytes = Buffer.from(signature, "base64url");
    const twin = BASE64_URL_CHARS.split("")
      .map((char) => `${signature.slice(0, -1)}${char}`)
      .find(
        (candidate) => candidate !== signature && Buffer.from(candidate, "base64url").equals(bytes),
      );
    expect(twin).toBeDefined();
    expect(codeOf(`${header}.${payload}.${twin ?? ""}`)).toBe("invalid_format");
  });

  it("refuses an expired token and one issued in the future", () => {
    const token = tokenOf();
    expect(codeOf(token, FIXED_NOW + 120_000)).toBe("expired");
    expect(codeOf(token, FIXED_NOW + 999_999)).toBe("expired");
    expect(codeOf(token, FIXED_NOW + 119_999)).toBe("ok");
    // No clock-skew window: a token whose `iat` is ahead of the clock is not yet a token.
    expect(codeOf(token, FIXED_NOW - 60_001)).toBe("invalid_claims");
    expect(codeOf(token, FIXED_NOW - 60_000)).toBe("ok");
    expect(codeOf(token, Number.NaN)).toBe("invalid_clock");
    expect(codeOf(token, 1.5)).toBe("invalid_clock");
  });

  it("refuses a token larger than the limit before parsing it", () => {
    const padded = "A".repeat(TOKEN_LIMITS.maxTokenBytes + 1);
    expect(codeOf(padded)).toBe("too_large");
    expect(Buffer.byteLength(padded, "utf8")).toBeGreaterThan(TOKEN_LIMITS.maxTokenBytes);
    // A claim set at every limit still fits: 32 scopes of exactly 256 characters.
    const maximal = signToken(
      claimsOf({
        scopes: Array.from(
          { length: 32 },
          (_, index) => `${String(index).padStart(3, "0")}${"s".repeat(253)}`,
        ),
      }),
      TEST_SIGNER,
    );
    expect(maximal.ok ? "ok" : maximal.code).toBe("ok");
    if (maximal.ok) {
      expect(Buffer.byteLength(maximal.token, "utf8")).toBeLessThan(TOKEN_LIMITS.maxTokenBytes);
      expect(codeOf(maximal.token)).toBe("ok");
    }
    expect(
      signToken(claimsOf({ scopes: Array.from({ length: 33 }, () => "s") }), TEST_SIGNER),
    ).toEqual({ ok: false, code: "invalid_claims" });
  });

  it("refuses claims that are out of shape, at signing and at verification", () => {
    const invalid: readonly Record<string, unknown>[] = [
      { delegationDepth: -1 },
      { delegationDepth: TOKEN_LIMITS.maxDelegationDepth + 1 },
      { delegationDepth: 1.5 },
      { sub: "" },
      { aud: "*" },
      { scopes: ["dossier‮read"] },
      { jti: "t\u00001" },
      { iss: "x".repeat(TOKEN_LIMITS.maxTextLength + 1) },
      { exp: FIXED_NOW - 60_000 },
      { exp: FIXED_NOW - 120_000 },
      { onBehalfOf: { userId: "u-42", roles: ["r"] } },
      { onBehalfOf: { userId: "u-42", roles: ["r"], branch: "almaty", extra: 1 } },
      { scopes: "dossier.read" },
      { extra: 1 },
      { iat: 0 },
    ];
    for (const overrides of invalid) {
      const label = JSON.stringify(overrides);
      expect(signToken(claimsOf(overrides), TEST_SIGNER), label).toEqual({
        ok: false,
        code: "invalid_claims",
      });
      // The same claims, signed as raw bytes, are refused on the way in as well.
      expect(codeOf(tokenOverPayload(JSON.stringify(claimsOf(overrides)))), label).not.toBe("ok");
    }
    for (const bad of [undefined, null, 42, {}, [], "a.b", "a.b.c.d", "..", "a..c"]) {
      expect(codeOf(bad), JSON.stringify(bad)).toBe("invalid_format");
    }
  });

  it("binds the signature to this protocol: a signature over the bare segments is refused", () => {
    const [header, payload] = segmentsOf(tokenOf());
    // What a signer of another protocol would produce over the same segments.
    const bare = Buffer.from(TEST_SIGNER.sign(TEXT.encode(`${header}.${payload}`))).toString(
      "base64url",
    );
    expect(codeOf(`${header}.${payload}.${bare}`)).toBe("bad_signature");
    const otherDomain = Buffer.from(
      TEST_SIGNER.sign(TEXT.encode(`mcpshield-evidence/passport-v1\n${header}.${payload}`)),
    ).toString("base64url");
    expect(codeOf(`${header}.${payload}.${otherDomain}`)).toBe("bad_signature");
    expect(SIGNING_DOMAIN).toBe("mcpshield-identity/identity-token-v1\n");
  });

  it("accepts only a literal true from a verifier, and refuses repeated set members", () => {
    const token = tokenOf();
    // A verifier backed by a key service could answer with a Promise. A Promise is truthy, and
    // treating truthy as verified would accept every signature.
    const answers: readonly unknown[] = [
      Promise.resolve(false),
      Promise.resolve(true),
      "true",
      1,
      {},
      [],
      undefined,
      null,
      0,
    ];
    for (const answer of answers) {
      const verifier = {
        algorithm: "ed25519" as const,
        keyId: "k",
        verify: (): boolean => answer as boolean,
      };
      const result = verifyToken(token, verifier, FIXED_NOW);
      expect(result.ok ? "ok" : result.code, String(answer)).toBe("bad_signature");
    }
    // A verifier that throws is a failed signature, not a malformed token.
    const throwing = {
      algorithm: "ed25519" as const,
      keyId: "k",
      verify: (): boolean => {
        throw new Error("hsm");
      },
    };
    const thrown = verifyToken(token, throwing, FIXED_NOW);
    expect(thrown.ok ? "ok" : thrown.code).toBe("bad_signature");
    // The PDP reads labels, roles and scopes as sets, so a repeated member is malformed.
    for (const overrides of [
      { agentLabels: ["credit_officer", "credit_officer"] },
      { scopes: ["dossier.read", "dossier.read"] },
      { onBehalfOf: { userId: "u-42", roles: ["r", "r"], branch: "almaty" } },
    ]) {
      expect(signToken(claimsOf(overrides), TEST_SIGNER), JSON.stringify(overrides)).toEqual({
        ok: false,
        code: "invalid_claims",
      });
    }
  });

  it("is deterministic: one set of claims, one token", () => {
    const first = tokenOf();
    for (let round = 0; round < 10; round += 1) {
      expect(tokenOf()).toBe(first);
    }
    // Key order of the input does not change the token: the payload is canonicalized.
    const reordered = signToken(
      {
        jti: "t-1",
        agentLabels: ["credit_officer"],
        delegationDepth: 1,
        onBehalfOf: { branch: "almaty", roles: ["credit_officer"], userId: "u-42" },
        scopes: ["dossier.read"],
        iat: FIXED_NOW - 60_000,
        exp: FIXED_NOW + 120_000,
        aud: AUDIENCE,
        sub: "agent-credit-1",
        iss: "idp.bank.internal",
      },
      TEST_SIGNER,
    );
    expect(reordered.ok ? reordered.token : reordered.code).toBe(first);
    expect(Object.isFrozen(TOKEN_LIMITS)).toBe(true);
  });
});
