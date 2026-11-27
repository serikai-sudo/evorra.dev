import { describe, expect, it } from "vitest";

import { createIdentityResolverFromEnv } from "./env";
import { signToken } from "./token";
import {
  AUDIENCE,
  ISSUER,
  keySpellings,
  OPEN_SIGNAL,
  OTHER_AUDIENCE,
  RFC8032_TEST2,
  signerOf,
  TEST_SIGNER,
  transportOf,
} from "./test-support";
import { IdentityError, type PrincipalResolver } from "./types";

const PUBLIC_KEY = keySpellings().public.pem;

function resolverFor(audience: string): PrincipalResolver {
  const built = createIdentityResolverFromEnv({
    MCPSHIELD_IDENTITY_PUBLIC_KEY: PUBLIC_KEY,
    MCPSHIELD_IDENTITY_AUDIENCE: audience,
    MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: ISSUER,
    MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES: "300",
  });
  if (!built.ok) {
    throw new Error(built.code);
  }
  return built.resolver;
}

function liveToken(audience: string, overrides: Record<string, unknown> = {}): string {
  const now = Date.now();
  const result = signToken(
    {
      iss: ISSUER,
      sub: "agent-credit-1",
      aud: audience,
      iat: now - 1_000,
      exp: now + 60_000,
      scopes: ["dossier.read"],
      onBehalfOf: { userId: "u-42", roles: ["credit_officer"], branch: "almaty" },
      delegationDepth: 1,
      agentLabels: ["credit_officer"],
      jti: "t-live",
      ...overrides,
    },
    TEST_SIGNER,
  );
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.token;
}

async function codeOf(resolver: PrincipalResolver, token: unknown): Promise<string> {
  try {
    await resolver.resolve({ transportContext: transportOf(token), signal: OPEN_SIGNAL });
    return "resolved";
  } catch (error) {
    if (error instanceof IdentityError) {
      return error.code;
    }
    throw error;
  }
}

describe("identity end to end", () => {
  it("a real key pair, a signed token and an environment-built resolver give a principal", async () => {
    const resolver = resolverFor(AUDIENCE);
    const principal = await resolver.resolve({
      transportContext: transportOf(liveToken(AUDIENCE)),
      signal: OPEN_SIGNAL,
    });
    expect(principal.agent).toEqual({ id: "agent-credit-1", labels: ["credit_officer"] });
    expect(principal.user).toEqual({ id: "u-42", roles: ["credit_officer"], branch: "almaty" });
    expect(principal.requestContext.branch).toBe("almaty");
    expect(principal.requestContext.dataClass).toBe("pii");
    expect(principal.requestContext.hour).toBeGreaterThanOrEqual(0);
    expect(principal.requestContext.hour).toBeLessThanOrEqual(23);
  });

  it("one altered byte anywhere in the token is refused", async () => {
    const resolver = resolverFor(AUDIENCE);
    const token = liveToken(AUDIENCE);
    expect(await codeOf(resolver, token)).toBe("resolved");
    const codes = new Set<string>();
    for (const index of [0, 5, 40, Math.floor(token.length / 2), token.length - 1]) {
      const original = token[index] ?? "A";
      const replacement = original === "A" ? "B" : "A";
      const altered = `${token.slice(0, index)}${replacement}${token.slice(index + 1)}`;
      expect(altered).not.toBe(token);
      codes.add(await codeOf(resolver, altered));
    }
    // Every alteration is refused; which code depends on which segment was touched.
    expect(codes.has("resolved")).toBe(false);
    for (const code of codes) {
      expect(["bad_signature", "invalid_format", "unsupported_alg", "invalid_claims"]).toContain(
        code,
      );
    }
    // A token signed by another issuer's key, with every claim correct, is refused.
    const foreign = signToken(
      {
        iss: ISSUER,
        sub: "agent-credit-1",
        aud: AUDIENCE,
        iat: Date.now() - 1_000,
        exp: Date.now() + 60_000,
        scopes: [],
        delegationDepth: 0,
        agentLabels: ["credit_officer"],
        jti: "t-foreign",
      },
      signerOf(RFC8032_TEST2.privateKey),
    );
    expect(foreign.ok).toBe(true);
    expect(await codeOf(resolver, foreign.ok ? foreign.token : "")).toBe("bad_signature");
  });

  it("a token for one server does not resolve on another: passthrough is refused both ways", async () => {
    // One issuer, one key, two servers. Nothing distinguishes the tokens but their audience.
    const credit = resolverFor(AUDIENCE);
    const payments = resolverFor(OTHER_AUDIENCE);
    const creditToken = liveToken(AUDIENCE);
    const paymentsToken = liveToken(OTHER_AUDIENCE);
    expect(await codeOf(credit, creditToken)).toBe("resolved");
    expect(await codeOf(payments, paymentsToken)).toBe("resolved");
    expect(await codeOf(payments, creditToken)).toBe("audience_mismatch");
    expect(await codeOf(credit, paymentsToken)).toBe("audience_mismatch");
  });
});
