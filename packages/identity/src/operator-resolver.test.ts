import { describe, expect, it } from "vitest";

import {
  createOperatorAuthResolver,
  OPERATOR_RESOLVER_DEFAULTS,
  OPERATOR_RESOLVER_LIMITS,
  type OperatorAuthResolver,
  type OperatorResolverConfig,
} from "./operator-resolver";
import { type OperatorRole, signOperatorToken } from "./operator-token";
import {
  AUDIENCE,
  FIXED_NOW,
  ISSUER,
  OTHER_AUDIENCE,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import { IdentityError } from "./types";

const SUB = "aigerim@bank.example";

function tokenOf(overrides: Record<string, unknown> = {}): string {
  const signed = signOperatorToken(
    {
      iss: ISSUER,
      sub: SUB,
      aud: AUDIENCE,
      iat: FIXED_NOW - 1_000,
      exp: FIXED_NOW + 600_000,
      roles: ["operator"],
      mfaVerified: true,
      jti: "op-token-1",
      ...overrides,
    },
    TEST_SIGNER,
  );
  if (!signed.ok) {
    throw new Error(signed.code);
  }
  return signed.token;
}

function resolverOf(overrides: Partial<OperatorResolverConfig> = {}): OperatorAuthResolver {
  return createOperatorAuthResolver({
    verifier: TEST_VERIFIER,
    expectedAudience: AUDIENCE,
    trustedIssuers: [ISSUER],
    now: () => FIXED_NOW,
    ...overrides,
  });
}

describe("operator resolver: authorises", () => {
  it("accepts a well-formed token and returns its claims", () => {
    const result = resolverOf().authorize(tokenOf(), "any");
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error(result.code);
    }
    expect(result.claims.sub).toBe(SUB);
    expect(result.claims.roles).toEqual(["operator"]);
    expect(Object.isFrozen(resolverOf())).toBe(true);
  });

  it.each([
    ["admin", "admin", true],
    ["admin", "operator", true],
    ["admin", "reviewer", true],
    ["operator", "operator", true],
    ["operator", "reviewer", true],
    ["operator", "admin", false],
    ["reviewer", "reviewer", true],
    ["reviewer", "operator", false],
    ["reviewer", "admin", false],
  ])("a %s asked for %s", (held, required, allowed) => {
    const result = resolverOf().authorize(tokenOf({ roles: [held] }), required as OperatorRole);
    if (allowed) {
      expect(result.ok).toBe(true);
    } else {
      expect(result).toEqual({ ok: false, code: "insufficient_role" });
    }
  });

  it("checks the role only after the token is known to be authentic", () => {
    // A forged token claiming `admin`: the payload is replaced and the signature left alone.
    const [header, , signature] = tokenOf().split(".");
    const forgedPayload = Buffer.from(
      JSON.stringify({
        aud: AUDIENCE,
        exp: FIXED_NOW + 600_000,
        iat: FIXED_NOW - 1_000,
        iss: ISSUER,
        jti: "op-token-1",
        mfaVerified: true,
        roles: ["admin"],
        sub: SUB,
      }),
      "utf8",
    ).toString("base64url");
    const forged = `${header ?? ""}.${forgedPayload}.${signature ?? ""}`;
    // Not `insufficient_role`, and not an accepted admin: a forgery.
    expect(resolverOf().authorize(forged, "admin")).toEqual({ ok: false, code: "bad_signature" });
    expect(resolverOf().authorize(forged, "any")).toEqual({ ok: false, code: "bad_signature" });
  });
});

describe("operator resolver: refuses", () => {
  it("refuses a token minted for another control plane, however near the miss", () => {
    for (const aud of [
      OTHER_AUDIENCE,
      `${AUDIENCE} `,
      ` ${AUDIENCE}`,
      AUDIENCE.toUpperCase(),
      `${AUDIENCE}/`,
    ]) {
      expect(resolverOf().authorize(tokenOf({ aud }), "any"), aud).toEqual({
        ok: false,
        code: "audience_mismatch",
      });
    }
    // The resolver's own audience is one scalar; a wildcard is refused at construction.
    expect(() => resolverOf({ expectedAudience: "*" })).toThrow(IdentityError);
  });

  it("refuses an untrusted issuer, an expired token and one not yet valid", () => {
    expect(resolverOf().authorize(tokenOf({ iss: "idp.evil.example" }), "any")).toEqual({
      ok: false,
      code: "issuer_mismatch",
    });
    expect(resolverOf({ now: () => FIXED_NOW + 600_000 }).authorize(tokenOf(), "any")).toEqual({
      ok: false,
      code: "expired",
    });
    expect(resolverOf().authorize(tokenOf({ iat: FIXED_NOW + 1_000 }), "any")).toEqual({
      ok: false,
      code: "invalid_claims",
    });
  });

  it("refuses a long-lived token: the ttl ceiling is the resolver's, not the issuer's", () => {
    const atTheLimit = tokenOf({
      iat: FIXED_NOW - 1_000,
      exp: FIXED_NOW - 1_000 + OPERATOR_RESOLVER_DEFAULTS.maxTtlMs,
    });
    expect(resolverOf().authorize(atTheLimit, "any").ok).toBe(true);
    const oneMoreMs = tokenOf({
      iat: FIXED_NOW - 1_000,
      exp: FIXED_NOW - 1_000 + OPERATOR_RESOLVER_DEFAULTS.maxTtlMs + 1,
    });
    expect(resolverOf().authorize(oneMoreMs, "any")).toEqual({ ok: false, code: "invalid_claims" });
    // A token the operator's own deployment considers short-lived can still be too long here.
    expect(resolverOf({ maxTtlMs: 60_000 }).authorize(atTheLimit, "any")).toEqual({
      ok: false,
      code: "invalid_claims",
    });
  });

  it("refuses a token minted without the second factor", () => {
    expect(resolverOf().authorize(tokenOf({ mfaVerified: false }), "any")).toEqual({
      ok: false,
      code: "invalid_claims",
    });
  });

  it("refuses malformed input without throwing", () => {
    const resolver = resolverOf();
    const malformed: readonly unknown[] = ["", "a.b.c", 42, null, undefined, {}, Symbol("s")];
    for (const [index, token] of malformed.entries()) {
      expect(resolver.authorize(token, "any").ok, String(index)).toBe(false);
    }
  });

  it("reports an unusable clock and a throwing clock apart", () => {
    for (const now of [Number.NaN, 1.5, -1, Number.POSITIVE_INFINITY]) {
      expect(resolverOf({ now: () => now }).authorize(tokenOf(), "any"), String(now)).toEqual({
        ok: false,
        code: "invalid_clock",
      });
    }
    expect(
      resolverOf({
        now: () => {
          throw new Error("no clock");
        },
      }).authorize(tokenOf(), "any"),
    ).toEqual({ ok: false, code: "resolver_error" });
  });
});

describe("operator resolver: construction and capture", () => {
  it.each([
    ["config", undefined],
    ["config", null],
    ["config", "resolver"],
    ["verifier", { expectedAudience: AUDIENCE, trustedIssuers: [ISSUER] }],
    ["verifier", { verifier: {}, expectedAudience: AUDIENCE, trustedIssuers: [ISSUER] }],
    ["expectedAudience", { verifier: TEST_VERIFIER, trustedIssuers: [ISSUER] }],
    [
      "expectedAudience",
      { verifier: TEST_VERIFIER, expectedAudience: "", trustedIssuers: [ISSUER] },
    ],
    ["trustedIssuers", { verifier: TEST_VERIFIER, expectedAudience: AUDIENCE }],
    ["trustedIssuers", { verifier: TEST_VERIFIER, expectedAudience: AUDIENCE, trustedIssuers: [] }],
    [
      "maxTtlMs",
      {
        verifier: TEST_VERIFIER,
        expectedAudience: AUDIENCE,
        trustedIssuers: [ISSUER],
        maxTtlMs: 59_999,
      },
    ],
    [
      "maxTtlMs",
      {
        verifier: TEST_VERIFIER,
        expectedAudience: AUDIENCE,
        trustedIssuers: [ISSUER],
        maxTtlMs: OPERATOR_RESOLVER_LIMITS.maxTtlMs + 1,
      },
    ],
    [
      "now",
      { verifier: TEST_VERIFIER, expectedAudience: AUDIENCE, trustedIssuers: [ISSUER], now: 0 },
    ],
    [
      "[key]",
      {
        verifier: TEST_VERIFIER,
        expectedAudience: AUDIENCE,
        trustedIssuers: [ISSUER],
        department: "risk",
      },
    ],
  ])("refuses a config naming only the field: %s", (field, config) => {
    let thrown: unknown;
    try {
      createOperatorAuthResolver(config as OperatorResolverConfig);
    } catch (error: unknown) {
      thrown = error;
    }
    expect(thrown, field).toBeInstanceOf(IdentityError);
    if (thrown instanceof IdentityError) {
      expect(thrown.code).toBe("invalid_config");
      expect(thrown.field).toBe(field);
      // The message is derived from the code alone: no value ever reaches it.
      expect(thrown.message).toBe("identity_denied: invalid_config");
    }
  });

  it("captures the verifier at construction: a later edit changes no decision", () => {
    const mutable = {
      algorithm: "ed25519" as const,
      keyId: TEST_VERIFIER.keyId,
      verify: TEST_VERIFIER.verify.bind(TEST_VERIFIER),
    };
    const config: OperatorResolverConfig = {
      verifier: mutable,
      expectedAudience: AUDIENCE,
      trustedIssuers: [ISSUER],
      now: () => FIXED_NOW,
    };
    const resolver = createOperatorAuthResolver(config);
    // Swapping in an always-true verifier after the fact must not open the door.
    mutable.verify = () => true;
    const [header, , signature] = tokenOf().split(".");
    const forged = `${header ?? ""}.${Buffer.from(
      JSON.stringify({
        aud: AUDIENCE,
        exp: FIXED_NOW + 1_000,
        iat: FIXED_NOW,
        iss: ISSUER,
        jti: "x",
        mfaVerified: true,
        roles: ["admin"],
        sub: SUB,
      }),
      "utf8",
    ).toString("base64url")}.${signature ?? ""}`;
    expect(resolver.authorize(forged, "admin")).toEqual({ ok: false, code: "bad_signature" });
    // The audience is captured too.
    Reflect.set(config, "expectedAudience", OTHER_AUDIENCE);
    expect(resolver.authorize(tokenOf(), "any").ok).toBe(true);
  });

  it("treats a verifier that answers with a promise as no verification at all", () => {
    const resolver = resolverOf({
      verifier: { ...TEST_VERIFIER, verify: (): never => Promise.resolve(true) as never },
    });
    expect(resolver.authorize(tokenOf(), "admin")).toEqual({ ok: false, code: "bad_signature" });
  });

  it("never lets a claim value or a key reach a refusal", () => {
    const refusals = [
      resolverOf().authorize(tokenOf({ aud: OTHER_AUDIENCE }), "any"),
      resolverOf().authorize(tokenOf({ iss: "idp.evil.example" }), "any"),
      resolverOf().authorize(tokenOf({ roles: ["reviewer"] }), "admin"),
      resolverOf().authorize("garbage", "any"),
    ];
    const serialized = JSON.stringify(refusals);
    expect(serialized).not.toContain(SUB);
    expect(serialized).not.toContain(OTHER_AUDIENCE);
    expect(serialized).not.toContain("idp.evil.example");
    expect(serialized).not.toContain(TEST_VERIFIER.keyId);
    expect(JSON.parse(serialized)).toEqual([
      { ok: false, code: "audience_mismatch" },
      { ok: false, code: "issuer_mismatch" },
      { ok: false, code: "insufficient_role" },
      { ok: false, code: "invalid_format" },
    ]);
  });
});

describe("findings of the step 20a review", () => {
  it('authenticates on "any" and still refuses the role a route asks for', () => {
    // `requiredRole` is not optional, so a route cannot end up with authentication and no
    // authorisation by forgetting an argument. A route genuinely open to any authenticated
    // operator has to say so, and saying so is not the same as asking for a role.
    const reviewer = tokenOf({ roles: ["reviewer"] });
    expect(resolverOf().authorize(reviewer, "any").ok).toBe(true);
    expect(resolverOf().authorize(reviewer, "operator")).toEqual({
      ok: false,
      code: "insufficient_role",
    });
    // And `"any"` is not a role: a malformed token is still refused, not given an anonymous pass.
    expect(resolverOf().authorize("garbage", "any")).toEqual({
      ok: false,
      code: "invalid_format",
    });
  });

  it("survives a verifier that answers with a rejected promise, instead of exiting", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const resolver = resolverOf({
        verifier: {
          ...TEST_VERIFIER,
          verify: (): never => Promise.reject(new Error("kms down")) as never,
        },
      });
      expect(resolver.authorize(tokenOf(), "any")).toEqual({ ok: false, code: "bad_signature" });
      // The control rejection proves the listener can see one at the moment of the assertion.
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
});
