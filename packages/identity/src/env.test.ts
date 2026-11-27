import { describe, expect, it } from "vitest";

import { createIdentityResolverFromEnv, IdentityResolverEnvSchema } from "./env";
import { RESOLVER_DEFAULTS, RESOLVER_LIMITS } from "./resolver";
import { AUDIENCE, ISSUER, keySpellings } from "./test-support";

const PUBLIC_KEY = keySpellings().public.pem;

function envOf(
  overrides: Record<string, string | undefined> = {},
): Record<string, string | undefined> {
  return {
    MCPSHIELD_IDENTITY_PUBLIC_KEY: PUBLIC_KEY,
    MCPSHIELD_IDENTITY_AUDIENCE: AUDIENCE,
    MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: ISSUER,
    ...overrides,
  };
}

function codeOf(overrides: Record<string, string | undefined> = {}): string {
  const result = createIdentityResolverFromEnv(envOf(overrides));
  return result.ok ? "ok" : result.code;
}

describe("createIdentityResolverFromEnv", () => {
  it("builds a resolver from a complete environment, in every key spelling", () => {
    const result = createIdentityResolverFromEnv(envOf());
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error(result.code);
    }
    expect(typeof result.resolver.resolve).toBe("function");
    for (const [name, key] of Object.entries(keySpellings().public)) {
      expect(codeOf({ MCPSHIELD_IDENTITY_PUBLIC_KEY: key }), name).toBe("ok");
    }
    // Several issuers, with whitespace around them, and unrelated variables alongside.
    expect(
      codeOf({
        MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: ` ${ISSUER} , idp.partner.example `,
        UNRELATED: "x",
      }),
    ).toBe("ok");
  });

  it("refuses an environment that is missing a variable it cannot default", () => {
    expect(codeOf({ MCPSHIELD_IDENTITY_PUBLIC_KEY: undefined })).toBe("missing_public_key");
    expect(codeOf({ MCPSHIELD_IDENTITY_PUBLIC_KEY: "  " })).toBe("missing_public_key");
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: undefined })).toBe("missing_audience");
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: "" })).toBe("missing_audience");
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: undefined })).toBe(
      "missing_trusted_issuers",
    );
    expect(createIdentityResolverFromEnv({})).toEqual({ ok: false, code: "missing_audience" });
  });

  it("refuses an audience that is a wildcard or not safe text: no passthrough by configuration", () => {
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: "*" })).toBe("invalid_audience");
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: "mcp://a‮b" })).toBe("invalid_audience");
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: "a\u0000b" })).toBe("invalid_audience");
    expect(
      codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: "x".repeat(RESOLVER_LIMITS.maxTextLength + 1) }),
    ).toBe("invalid_audience");
    // There is no syntax for a list: a comma is part of the one audience, and then not safe.
    expect(codeOf({ MCPSHIELD_IDENTITY_AUDIENCE: `${AUDIENCE},mcp://payments` })).toBe("ok");
    const built = createIdentityResolverFromEnv(
      envOf({ MCPSHIELD_IDENTITY_AUDIENCE: `${AUDIENCE},mcp://payments` }),
    );
    expect(built.ok).toBe(true);
  });

  it("refuses a trusted-issuer list that is empty, oversized or malformed", () => {
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: "," })).toBe("invalid_trusted_issuers");
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: `${ISSUER},` })).toBe(
      "invalid_trusted_issuers",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: `${ISSUER},,x` })).toBe(
      "invalid_trusted_issuers",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: "a‮b" })).toBe("invalid_trusted_issuers");
    const many = Array.from({ length: RESOLVER_LIMITS.maxIssuers + 1 }, (_, i) => `i${String(i)}`);
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: many.join(",") })).toBe(
      "invalid_trusted_issuers",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: many.slice(1).join(",") })).toBe("ok");
  });

  it("defaults the bounded numbers and refuses each out-of-range value by name", () => {
    const parsed = IdentityResolverEnvSchema.safeParse(envOf());
    expect(parsed.success).toBe(true);
    if (!parsed.success) {
      throw new Error("schema");
    }
    expect(parsed.data).toEqual({
      publicKey: PUBLIC_KEY,
      audience: AUDIENCE,
      trustedIssuers: [ISSUER],
      maxTtlMs: RESOLVER_DEFAULTS.maxTtlMs,
      maxDelegationDepth: RESOLVER_DEFAULTS.maxDelegationDepth,
      hourOffsetMinutes: RESOLVER_DEFAULTS.hourOffsetMinutes,
    });
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_TTL_MS: "999" })).toBe("invalid_max_ttl_ms");
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_TTL_MS: "3600001" })).toBe("invalid_max_ttl_ms");
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_TTL_MS: "5m" })).toBe("invalid_max_ttl_ms");
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_TTL_MS: "60000" })).toBe("ok");
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_DELEGATION_DEPTH: "9" })).toBe(
      "invalid_max_delegation_depth",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_DELEGATION_DEPTH: "-1" })).toBe(
      "invalid_max_delegation_depth",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_MAX_DELEGATION_DEPTH: "0" })).toBe("ok");
    expect(codeOf({ MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES: "841" })).toBe(
      "invalid_hour_offset_minutes",
    );
    expect(codeOf({ MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES: "-300" })).toBe("ok");
    expect(codeOf({ MCPSHIELD_IDENTITY_HOUR_OFFSET_MINUTES: "1.5" })).toBe(
      "invalid_hour_offset_minutes",
    );
  });

  it("never echoes an environment value: results carry codes only", () => {
    const serialized = JSON.stringify([
      createIdentityResolverFromEnv(envOf()),
      createIdentityResolverFromEnv(envOf({ MCPSHIELD_IDENTITY_AUDIENCE: "*" })),
      createIdentityResolverFromEnv(envOf({ MCPSHIELD_IDENTITY_PUBLIC_KEY: "broken" })),
      createIdentityResolverFromEnv(
        envOf({ MCPSHIELD_IDENTITY_TRUSTED_ISSUERS: "secret-issuer‮" }),
      ),
    ]);
    for (const secret of [PUBLIC_KEY, keySpellings().public.hex, "secret-issuer", "broken"]) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain(AUDIENCE);
  });
});
