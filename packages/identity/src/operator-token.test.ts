import { canonicalJson } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import {
  OPERATOR_HEADER_SEGMENT,
  OPERATOR_ROLES,
  OPERATOR_SIGNING_DOMAIN,
  OPERATOR_TOKEN_LIMITS,
  type OperatorClaims,
  type OperatorRole,
  satisfiesRole,
  signOperatorToken,
  verifyOperatorToken,
} from "./operator-token";
import { SIGNING_DOMAIN, signToken } from "./token";
import {
  AUDIENCE,
  FIXED_NOW,
  FOREIGN_SIGNER,
  FOREIGN_VERIFIER,
  ISSUER,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";

const SUB = "aigerim@bank.example";

function operatorClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    sub: SUB,
    aud: AUDIENCE,
    iat: FIXED_NOW - 1_000,
    exp: FIXED_NOW + 600_000,
    roles: ["operator"],
    mfaVerified: true,
    jti: "op-token-1",
    ...overrides,
  };
}

function tokenOf(overrides: Record<string, unknown> = {}): string {
  const signed = signOperatorToken(operatorClaims(overrides), TEST_SIGNER);
  if (!signed.ok) {
    throw new Error(signed.code);
  }
  return signed.token;
}

describe("operator token: round trip", () => {
  it("signs and verifies, returning exactly the claims that were signed", () => {
    const token = tokenOf();
    const verified = verifyOperatorToken(token, TEST_VERIFIER, FIXED_NOW);
    expect(verified).toEqual({
      ok: true,
      claims: {
        iss: ISSUER,
        sub: SUB,
        aud: AUDIENCE,
        iat: FIXED_NOW - 1_000,
        exp: FIXED_NOW + 600_000,
        roles: ["operator"],
        mfaVerified: true,
        jti: "op-token-1",
      } satisfies OperatorClaims,
    });
    // The header is one constant, and the token carries it already encoded.
    expect(token.split(".")[0]).toBe(OPERATOR_HEADER_SEGMENT);
    expect(Buffer.from(OPERATOR_HEADER_SEGMENT, "base64url").toString("utf8")).toBe(
      canonicalJson({ alg: "EdDSA", typ: "mcpshield-operator-v1" }),
    );
  });

  it("is deterministic and independent of the key order of the claims", () => {
    const tokens = Array.from({ length: 10 }, () => tokenOf());
    expect(new Set(tokens).size).toBe(1);
    const reordered = signOperatorToken(
      {
        jti: "op-token-1",
        mfaVerified: true,
        roles: ["operator"],
        exp: FIXED_NOW + 600_000,
        iat: FIXED_NOW - 1_000,
        aud: AUDIENCE,
        sub: SUB,
        iss: ISSUER,
      },
      TEST_SIGNER,
    );
    expect(reordered.ok && reordered.token).toBe(tokens[0]);
  });

  it("carries no agent claim: the two token shapes do not overlap", () => {
    const payload = JSON.parse(
      Buffer.from(tokenOf().split(".")[1] ?? "", "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(Object.keys(payload).sort()).toEqual([
      "aud",
      "exp",
      "iat",
      "iss",
      "jti",
      "mfaVerified",
      "roles",
      "sub",
    ]);
    for (const agentOnly of ["agentLabels", "onBehalfOf", "delegationDepth", "scopes"]) {
      expect(Object.hasOwn(payload, agentOnly), agentOnly).toBe(false);
      // And such a claim is refused outright, rather than ignored.
      expect(signOperatorToken(operatorClaims({ [agentOnly]: [] }), TEST_SIGNER)).toEqual({
        ok: false,
        code: "invalid_claims",
      });
    }
  });
});

describe("operator token: forgery", () => {
  it("refuses a tampered payload, a tampered signature and a foreign key", () => {
    const [header, payload, signature] = tokenOf().split(".");
    const forged = Buffer.from(
      canonicalJson(operatorClaims({ roles: ["admin"] }) as never),
      "utf8",
    ).toString("base64url");
    // The one attack this token exists to stop: claiming a stronger role.
    expect(
      verifyOperatorToken(`${header ?? ""}.${forged}.${signature ?? ""}`, TEST_VERIFIER, FIXED_NOW),
    ).toEqual({ ok: false, code: "bad_signature" });
    expect(
      verifyOperatorToken(
        `${header ?? ""}.${payload ?? ""}.${(signature ?? "").slice(0, -2)}AA`,
        TEST_VERIFIER,
        FIXED_NOW,
      ).ok,
    ).toBe(false);
    expect(verifyOperatorToken(tokenOf(), FOREIGN_VERIFIER, FIXED_NOW)).toEqual({
      ok: false,
      code: "bad_signature",
    });
  });

  it("keeps the two signing domains apart in both directions", () => {
    // The same claims signed with the agent domain are not an operator token, and the reverse.
    const message = `${OPERATOR_HEADER_SEGMENT}.${tokenOf().split(".")[1] ?? ""}`;
    const withAgentDomain = Buffer.from(
      TEST_SIGNER.sign(new TextEncoder().encode(`${SIGNING_DOMAIN}${message}`)),
    ).toString("base64url");
    expect(verifyOperatorToken(`${message}.${withAgentDomain}`, TEST_VERIFIER, FIXED_NOW)).toEqual({
      ok: false,
      code: "bad_signature",
    });

    const withoutDomain = Buffer.from(TEST_SIGNER.sign(new TextEncoder().encode(message))).toString(
      "base64url",
    );
    expect(verifyOperatorToken(`${message}.${withoutDomain}`, TEST_VERIFIER, FIXED_NOW)).toEqual({
      ok: false,
      code: "bad_signature",
    });
    expect(OPERATOR_SIGNING_DOMAIN.startsWith(SIGNING_DOMAIN)).toBe(false);
    expect(SIGNING_DOMAIN.startsWith(OPERATOR_SIGNING_DOMAIN)).toBe(false);
  });

  it("refuses an agent token presented as an operator token", () => {
    const agent = signToken(
      {
        iss: ISSUER,
        sub: "credit-bot",
        aud: AUDIENCE,
        exp: FIXED_NOW + 60_000,
        iat: FIXED_NOW - 1_000,
        scopes: ["read"],
        delegationDepth: 0,
        agentLabels: ["credit_officer"],
        jti: "agent-1",
      },
      TEST_SIGNER,
    );
    if (!agent.ok) {
      throw new Error(agent.code);
    }
    // Different header constant: refused before the signature is even considered.
    expect(verifyOperatorToken(agent.token, TEST_VERIFIER, FIXED_NOW)).toEqual({
      ok: false,
      code: "invalid_format",
    });
  });

  it("accepts only a literal true from the verifier", () => {
    const token = tokenOf();
    const answers: readonly unknown[] = [
      false,
      undefined,
      null,
      0,
      1,
      "true",
      {},
      [],
      Promise.resolve(true),
    ];
    for (const answer of answers) {
      const verifier = { ...TEST_VERIFIER, verify: (): unknown => answer };
      expect(
        verifyOperatorToken(token, verifier as typeof TEST_VERIFIER, FIXED_NOW),
        String(answer),
      ).toEqual({ ok: false, code: "bad_signature" });
    }
    const throwing = {
      ...TEST_VERIFIER,
      verify: (): boolean => {
        throw new Error("hsm down");
      },
    };
    expect(verifyOperatorToken(token, throwing, FIXED_NOW)).toEqual({
      ok: false,
      code: "bad_signature",
    });
  });

  it("tells a different algorithm from a malformed header", () => {
    const payloadAndSignature = tokenOf().split(".").slice(1).join(".");
    const rsHeader = Buffer.from(
      canonicalJson({ alg: "RS256", typ: "mcpshield-operator-v1" }),
      "utf8",
    ).toString("base64url");
    expect(
      verifyOperatorToken(`${rsHeader}.${payloadAndSignature}`, TEST_VERIFIER, FIXED_NOW),
    ).toEqual({ ok: false, code: "unsupported_alg" });
    const extraHeader = Buffer.from(
      canonicalJson({ alg: "EdDSA", kid: "k1", typ: "mcpshield-operator-v1" }),
      "utf8",
    ).toString("base64url");
    expect(
      verifyOperatorToken(`${extraHeader}.${payloadAndSignature}`, TEST_VERIFIER, FIXED_NOW),
    ).toEqual({ ok: false, code: "invalid_format" });
  });

  it("insists on canonical form: one set of claims has one spelling", () => {
    const token = tokenOf();
    const [header, payload, signature] = token.split(".");
    // A payload with the same claims in another key order is a different byte string, so its
    // signature does not verify; and with the matching signature it is not canonical.
    const nonCanonical = Buffer.from(
      JSON.stringify({
        sub: SUB,
        iss: ISSUER,
        aud: AUDIENCE,
        iat: FIXED_NOW - 1_000,
        exp: FIXED_NOW + 600_000,
        roles: ["operator"],
        mfaVerified: true,
        jti: "op-token-1",
      }),
      "utf8",
    ).toString("base64url");
    const resigned = Buffer.from(
      TEST_SIGNER.sign(
        new TextEncoder().encode(`${OPERATOR_SIGNING_DOMAIN}${header ?? ""}.${nonCanonical}`),
      ),
    ).toString("base64url");
    expect(
      verifyOperatorToken(`${header ?? ""}.${nonCanonical}.${resigned}`, TEST_VERIFIER, FIXED_NOW),
    ).toEqual({ ok: false, code: "invalid_format" });
    // A second spelling of the same signature is not the same token either.
    expect(
      verifyOperatorToken(
        `${header ?? ""}.${payload ?? ""}.${(signature ?? "").replace(/-/g, "+")}`,
        TEST_VERIFIER,
        FIXED_NOW,
      ).ok,
    ).toBe(false);
  });
});

describe("operator token: claims", () => {
  it.each([
    ["no at sign", "aigerim.bank.example"],
    ["two at signs", "a@b@bank.example"],
    ["no dot in the domain", "aigerim@bank"],
    ["whitespace", "aigerim @bank.example"],
    ["empty", ""],
    ["only a domain", "@bank.example"],
    // One identity, one spelling: `A@bank.example` and `a@bank.example` would otherwise be two
    // accounts for one human, and that human could approve their own policy change.
    ["an uppercase variant", "Aigerim@bank.example"],
    ["uppercase in the domain", "aigerim@Bank.example"],
    ["a decomposed spelling", "cafe\u0301@bank.example"],
  ])("refuses a subject that is %s", (_label, sub) => {
    expect(signOperatorToken(operatorClaims({ sub }), TEST_SIGNER)).toEqual({
      ok: false,
      code: "invalid_claims",
    });
  });

  it.each([
    ["an unknown role", { roles: ["root"] }],
    ["a repeated role", { roles: ["operator", "operator"] }],
    ["no role at all", { roles: [] }],
    ["roles as a string", { roles: "admin" }],
    ["a wildcard audience", { aud: "*" }],
    ["mfa as a string", { mfaVerified: "true" }],
    ["exp before iat", { exp: FIXED_NOW - 2_000 }],
    ["exp equal to iat", { exp: FIXED_NOW - 1_000 }],
    ["a fractional instant", { iat: FIXED_NOW + 0.5 }],
    ["an unknown claim", { department: "risk" }],
  ])("refuses claims with %s", (_label, overrides) => {
    expect(signOperatorToken(operatorClaims(overrides), TEST_SIGNER)).toEqual({
      ok: false,
      code: "invalid_claims",
    });
  });

  it("refuses an expired token and one that is not yet valid", () => {
    expect(verifyOperatorToken(tokenOf(), TEST_VERIFIER, FIXED_NOW + 600_000)).toEqual({
      ok: false,
      code: "expired",
    });
    expect(
      verifyOperatorToken(tokenOf({ iat: FIXED_NOW + 1_000 }), TEST_VERIFIER, FIXED_NOW),
    ).toEqual({ ok: false, code: "invalid_claims" });
    expect(verifyOperatorToken(tokenOf(), TEST_VERIFIER, Number.NaN)).toEqual({
      ok: false,
      code: "invalid_clock",
    });
  });

  it("refuses a token larger than the limit and malformed shapes", () => {
    const oversized = signOperatorToken(
      operatorClaims({ jti: "j".repeat(OPERATOR_TOKEN_LIMITS.maxTextLength) }),
      {
        ...TEST_SIGNER,
        sign: () => new Uint8Array(OPERATOR_TOKEN_LIMITS.maxTokenBytes),
      },
    );
    expect(oversized).toEqual({ ok: false, code: "too_large" });
    for (const malformed of ["", "a", "a.b", "a.b.c.d", "a.b.!", 42, null, undefined]) {
      expect(verifyOperatorToken(malformed, TEST_VERIFIER, FIXED_NOW).ok, String(malformed)).toBe(
        false,
      );
    }
    expect(
      verifyOperatorToken(
        "x".repeat(OPERATOR_TOKEN_LIMITS.maxTokenBytes + 1),
        TEST_VERIFIER,
        FIXED_NOW,
      ),
    ).toEqual({ ok: false, code: "too_large" });
  });

  it("reports a signer that fails as a signing failure, never as a signature", () => {
    expect(
      signOperatorToken(operatorClaims(), {
        ...FOREIGN_SIGNER,
        sign: () => {
          throw new Error("key unavailable");
        },
      }),
    ).toEqual({ ok: false, code: "signing_failed" });
  });
});

describe("satisfiesRole: admin > operator > reviewer", () => {
  it("is a hierarchy, not an equality", () => {
    const table: readonly (readonly [OperatorRole[], OperatorRole, boolean])[] = [
      [["admin"], "admin", true],
      [["admin"], "operator", true],
      [["admin"], "reviewer", true],
      [["operator"], "admin", false],
      [["operator"], "operator", true],
      [["operator"], "reviewer", true],
      [["reviewer"], "admin", false],
      [["reviewer"], "operator", false],
      [["reviewer"], "reviewer", true],
      [["reviewer", "operator"], "operator", true],
      [[], "reviewer", false],
    ];
    for (const [held, required, expected] of table) {
      expect(satisfiesRole(held, required), `${held.join("+")} -> ${required}`).toBe(expected);
    }
    expect(OPERATOR_ROLES).toEqual(["reviewer", "operator", "admin"]);
    // A role outside the hierarchy satisfies nothing.
    expect(satisfiesRole(["admin"], "root" as OperatorRole)).toBe(false);
  });
});

describe("findings of the step 20a review", () => {
  it("accepts the composed spelling of the same address, so the rule is a canonical form", () => {
    // The rule refuses a non-canonical spelling rather than folding it, and the canonical one of
    // this very address is accepted: the check bounds what may be stored, it does not ban accents.
    const token = signOperatorToken(operatorClaims({ sub: "caf\u00e9@bank.example" }), TEST_SIGNER);
    expect(token.ok).toBe(true);
  });

  it("survives a verifier that answers with a rejected promise, instead of exiting", async () => {
    // An HSM- or KMS-backed verifier naturally returns a promise. A rejection nobody observes is
    // an `unhandledRejection`, and Node exits the process on it by default — the fail-closed
    // `!== true` check would become a crash, which is worse than the deny it was protecting.
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting = {
        ...TEST_VERIFIER,
        verify: (): never => Promise.reject(new Error("hsm down")) as never,
      };
      expect(verifyOperatorToken(tokenOf(), rejecting, FIXED_NOW)).toEqual({
        ok: false,
        code: "bad_signature",
      });
      // A rejection that genuinely goes unobserved, to prove this test can see one at all: the
      // event fires on a later turn, so the assertion has to wait for it.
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
